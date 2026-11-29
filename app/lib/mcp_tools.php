<?php
declare(strict_types=1);

/**
 * The MCP tool registry (docs/mcp-connector.md §4.2, §7): one source for tools/list and the
 * Tools tab of the MCP connector page. A tool is an array:
 *
 *   name, title, description      what the client and the reference show
 *   group                         a key of McpTools::GROUPS
 *   kind                          'read' or 'write'
 *   role                          'viewer', 'operator' or 'admin' (write tools: 'admin')
 *   page                          the UI path it mirrors, e.g. '/help'
 *   input                         JSON Schema of the arguments (the subset McpTools::validate() knows),
 *                                 a description on every property
 *   output                        the answer in words
 *   example_call, example_answer  made-up data (.test names, documentation addresses)
 *   errors                        code => the sentence the client gets
 *   annotations                   MCP tool annotations (the registry sets readOnlyHint itself)
 *   handler                       fn(array $args, McpContext $ctx): array — the answer
 *   prepare (write tools)         fn(array $args, McpContext $ctx): array — the validation, a dry run that saves
 *                                 nothing: either ['errors' => [field => sentence]] (nothing is saved) or
 *                                 ['summary' => ['opens' => [], 'attention' => [], 'item' => '…', 'detail' => [lines]]],
 *                                 what the write saves, built from validated fields only, never free text from the
 *                                 arguments; Mcp puts it into the write's answer as summary (lines)
 *   outsider (read tools, opt.)   true: the answer is mostly text that outsiders wrote (request paths, user agents,
 *                                 reasons derived from them). A token that can write never gets such a tool (§9)
 *
 * Handlers throw McpToolError with the sentence for the client. Arguments are validated against
 * `input` before `prepare` and `handler` run; unknown arguments are refused.
 */
final class McpTools
{
    public const GROUPS = [
        'status'         => 'Status and changes',
        'sites'          => 'Sites and backends',
        'access'         => 'Access and certificates',
        'security'       => 'Security',
        'activity'       => 'Activity and logs',
        'admin'          => 'Admin only',
        'help'           => 'Help',
        'write_sites'    => 'Write: sites and routes',
        'write_backends' => 'Write: backends',
        'write_signin'   => 'Write: sign-in providers',
        'write_settings' => 'Write: proxy settings',
    ];

    public const FIELDS = ['name', 'title', 'description', 'group', 'kind', 'role', 'page', 'input', 'output',
        'example_call', 'example_answer', 'errors', 'annotations', 'handler'];

    /** The JSON Schema keywords validate() checks, and those it only carries. Anything else is refused at registration. */
    public const KEYWORDS = ['type', 'required', 'properties', 'additionalProperties', 'enum', 'const', 'items',
        'minimum', 'maximum', 'minLength', 'maxLength', 'minItems', 'maxItems', 'pattern'];
    public const ANNOTATION_KEYWORDS = ['description', 'title', 'default', 'examples', 'format', '$schema'];

    /** What every write tool says it needs and does (tools/list and the Tools tab). */
    public const WRITE_NOTE = 'Needs a read-and-write token and the admin role. Saves to the working copy straight away; nothing goes live before Ready to apply on Changes and install.sh.';
    /** What a tool flagged outsider says (the Tools tab). */
    public const OUTSIDER_NOTE = 'A read-and-write token does not get this tool: its answer is mostly text that outsiders wrote. Use a read token.';

    private static ?array $base = null;
    private static array $extra = [];

    /** Every tool, keyed by name, in a fixed order. */
    public static function all(): array
    {
        if (self::$base === null) {
            $base = [];
            foreach ([...McpRead::tools(), ...McpWrite::tools()] as $t) {
                $t = self::check($t);
                if (isset($base[$t['name']])) throw new LogicException("MCP tool {$t['name']} is defined twice");
                $base[$t['name']] = $t;
            }
            self::$base = $base;
        }
        return array_replace(self::$base, self::$extra);
    }

    public static function get(string $name): ?array
    {
        return self::all()[$name] ?? null;
    }

    /** Add a tool (tests); replaces one of the same name. */
    public static function register(array $tool): void
    {
        $tool = self::check($tool);
        self::$extra[$tool['name']] = $tool;
    }

    /** Remove the tools added with register(). */
    public static function reset(): void
    {
        self::$extra = [];
    }

    /** May this context call (and so list) the tool? The role is the one read fresh for this call. */
    public static function allowed(array $tool, McpContext $ctx): bool
    {
        return self::reaches($tool, $ctx) && !self::withheld($tool, $ctx);
    }

    /** The role and the scope reach the tool: the role it needs; for a write tool, a read-and-write token of an admin. */
    private static function reaches(array $tool, McpContext $ctx): bool
    {
        if ((Auth::ROLES[$ctx->role] ?? 0) < Auth::ROLES[$tool['role']]) return false;
        return $tool['kind'] === 'read' || $ctx->canWrite();
    }

    /**
     * A tool whose answer is mostly outsider-written text, and a token that can write (scope
     * write, whatever the role is now): withheld, though the role reaches it (docs/mcp-connector.md
     * §9). The call gets withheldSentence(), not the unknown-tool error.
     */
    public static function withheld(array $tool, McpContext $ctx): bool
    {
        return !empty($tool['outsider']) && $ctx->writeToken() && self::reaches($tool, $ctx);
    }

    /** The sentence a withheld call gets: the tools a token that can write does not get, and what to do. */
    public static function withheldSentence(): string
    {
        return 'A token that can write does not read outsider-written data (' . implode(', ', array_keys(array_filter(self::all(), fn($t) => !empty($t['outsider']))))
            . '). Use a read token for that.';
    }

    /** The tools the context may call, keyed by name. */
    public static function forContext(McpContext $ctx): array
    {
        return array_filter(self::all(), fn($t) => self::allowed($t, $ctx));
    }

    /** A tool as tools/list sends it. */
    public static function listEntry(array $t): array
    {
        $desc = rtrim($t['description']) . "\n\nAnswer: " . $t['output'];
        if ($t['kind'] === 'write') $desc .= "\n\n" . self::WRITE_NOTE;
        return ['name' => $t['name'], 'title' => $t['title'], 'description' => $desc, 'inputSchema' => self::jsonSchema($t['input']),
            'annotations' => (object)$t['annotations']];
    }

    /** Empty "properties" must reach the client as {} and not []. */
    private static function jsonSchema(array $s): array
    {
        if (isset($s['properties'])) {
            $s['properties'] = $s['properties'] === [] ? new stdClass() : array_map(fn($p) => is_array($p) ? self::jsonSchema($p) : $p, $s['properties']);
        }
        if (isset($s['items']) && is_array($s['items'])) $s['items'] = self::jsonSchema($s['items']);
        if (isset($s['additionalProperties']) && is_array($s['additionalProperties'])) $s['additionalProperties'] = self::jsonSchema($s['additionalProperties']);
        return $s;
    }

    // ---------------------------------------------------------------- definitions

    /** Check a definition and add what the registry decides (annotations, strict input). Throws LogicException. */
    private static function check(array $t): array
    {
        $name = is_string($t['name'] ?? null) ? $t['name'] : '?';
        $bad = fn(string $why) => new LogicException("MCP tool $name: $why");
        foreach (self::FIELDS as $f) if (!array_key_exists($f, $t)) throw $bad("missing $f");
        if (!preg_match('/^[a-z][a-z0-9_]{1,63}$/', $name)) throw $bad('the name is lower case letters, digits and _');
        foreach (['title', 'description', 'output', 'page'] as $f) if (!is_string($t[$f]) || trim($t[$f]) === '') throw $bad("$f is empty");
        if (!isset(self::GROUPS[$t['group']])) throw $bad('unknown group');
        if (!in_array($t['kind'], ['read', 'write'], true)) throw $bad("kind is 'read' or 'write'");
        if (!isset(Auth::ROLES[$t['role']])) throw $bad('unknown role');
        if (!is_callable($t['handler'])) throw $bad('the handler is not callable');
        if (!is_array($t['errors']) || !is_array($t['annotations']) || !is_array($t['example_call'])) throw $bad('errors, annotations and example_call are arrays');
        if (!is_array($t['input']) || ($t['input']['type'] ?? null) !== 'object') throw $bad('the input schema is an object');
        self::checkSchema($t['input'], 'input', $bad);
        $t['input'] += ['properties' => [], 'additionalProperties' => false];
        if ($e = self::validate($t['input'], $t['example_call'])) throw $bad('the example call does not match the input: ' . implode(' ', $e));
        if (!is_bool($t['outsider'] ?? false)) throw $bad('outsider is true or false');
        $t['outsider'] = $t['outsider'] ?? false;
        if ($t['outsider'] && $t['kind'] !== 'read') throw $bad('only a read tool returns outsider-written text');
        if ($t['kind'] === 'write') {
            if ($t['role'] !== 'admin') throw $bad('write tools need the admin role');
            if (!is_callable($t['prepare'] ?? null)) throw $bad('a write tool needs prepare');
            $t['annotations'] = array_replace(['destructiveHint' => true], $t['annotations'], ['readOnlyHint' => false, 'idempotentHint' => false]);
        } else {
            $t['annotations'] = array_replace($t['annotations'], ['readOnlyHint' => true]);
        }
        return $t;
    }

    private static function checkSchema(array $s, string $at, Closure $bad): void
    {
        foreach ($s as $k => $v) {
            if (!in_array($k, self::KEYWORDS, true) && !in_array($k, self::ANNOTATION_KEYWORDS, true)) throw $bad("$at: unsupported keyword $k");
        }
        foreach ($s['properties'] ?? [] as $p => $ps) {
            if (!is_array($ps)) throw $bad("$at.$p is not a schema");
            if (!is_string($ps['description'] ?? null) || trim($ps['description']) === '') throw $bad("$at.$p has no description");
            self::checkSchema($ps, "$at.$p", $bad);
        }
        if (isset($s['items'])) {
            if (!is_array($s['items'])) throw $bad("$at.items is not a schema");
            self::checkSchema($s['items'], $at . '[]', $bad);
        }
        if (isset($s['additionalProperties']) && is_array($s['additionalProperties'])) self::checkSchema($s['additionalProperties'], "$at.*", $bad);
    }

    // ---------------------------------------------------------------- arguments

    /**
     * Check $value against the schema subset of KEYWORDS. Returns the sentences for the client
     * (empty when valid). Objects are strict: a key not in "properties" is refused unless
     * additionalProperties allows it. Values are never echoed, only names.
     */
    public static function validate(array $schema, mixed $value, string $path = ''): array
    {
        $at = $path === '' ? 'The arguments' : $path;
        if (isset($schema['type']) && !self::typeOk($schema['type'], $value)) return ["$at must be " . self::typeWords($schema['type']) . '.'];
        $errs = [];
        if (array_key_exists('const', $schema) && $value !== $schema['const']) $errs[] = "$at must be " . json_enc($schema['const']) . '.';
        if (isset($schema['enum']) && !in_array($value, $schema['enum'], true)) {
            $errs[] = "$at must be one of: " . implode(', ', array_map(fn($x) => is_string($x) ? $x : json_enc($x), $schema['enum'])) . '.';
        }
        if (is_string($value)) {
            $len = mb_strlen($value);
            if (isset($schema['minLength']) && $len < $schema['minLength']) $errs[] = $schema['minLength'] === 1 ? "$at must not be empty." : "$at must be at least {$schema['minLength']} characters long.";
            if (isset($schema['maxLength']) && $len > $schema['maxLength']) $errs[] = "$at must be at most {$schema['maxLength']} characters long.";
            if (isset($schema['pattern']) && !preg_match("\x01" . $schema['pattern'] . "\x01u", $value)) $errs[] = "$at has the wrong form.";
        }
        if (is_int($value) || is_float($value)) {
            if (isset($schema['minimum']) && $value < $schema['minimum']) $errs[] = "$at must be at least {$schema['minimum']}.";
            if (isset($schema['maximum']) && $value > $schema['maximum']) $errs[] = "$at must be at most {$schema['maximum']}.";
        }
        if (is_array($value) && array_is_list($value) && $value !== [] || is_array($value) && $value === [] && self::wantsList($schema)) {
            if (isset($schema['minItems']) && count($value) < $schema['minItems']) $errs[] = "$at needs at least {$schema['minItems']} " . ($schema['minItems'] === 1 ? 'entry.' : 'entries.');
            if (isset($schema['maxItems']) && count($value) > $schema['maxItems']) $errs[] = "$at takes at most {$schema['maxItems']} entries.";
            if (isset($schema['items'])) foreach ($value as $i => $x) array_push($errs, ...self::validate($schema['items'], $x, self::join($path, (string)$i)));
        } elseif (is_array($value)) {
            $props = $schema['properties'] ?? [];
            foreach ($schema['required'] ?? [] as $k) {
                if (!array_key_exists($k, $value)) $errs[] = ($path === '' ? 'Missing argument: ' : 'Missing field: ') . self::join($path, $k) . '.';
            }
            $more = $schema['additionalProperties'] ?? false;
            foreach ($value as $k => $x) {
                $k = (string)$k;
                if (isset($props[$k])) array_push($errs, ...self::validate($props[$k], $x, self::join($path, $k)));
                elseif (is_array($more)) array_push($errs, ...self::validate($more, $x, self::join($path, self::keyName($k))));
                elseif ($more !== true) {
                    $known = array_slice(array_keys($props), 0, 30);
                    $errs[] = ($path === '' ? 'Unknown argument: ' : 'Unknown field: ') . self::join($path, self::keyName($k)) . '.'
                        . ($known ? ' Allowed: ' . implode(', ', $known) . '.' : ' It takes none.');
                }
            }
        }
        return $errs;
    }

    private static function wantsList(array $schema): bool
    {
        $t = (array)($schema['type'] ?? []);
        return in_array('array', $t, true) && !in_array('object', $t, true);
    }

    private static function typeOk(string|array $type, mixed $v): bool
    {
        foreach ((array)$type as $t) {
            $ok = match ($t) {
                'string'  => is_string($v),
                'integer' => is_int($v) || is_float($v) && floor($v) === $v && abs($v) < 2 ** 53,
                'number'  => is_int($v) || is_float($v),
                'boolean' => is_bool($v),
                'null'    => $v === null,
                'object'  => is_array($v) && ($v === [] || !array_is_list($v)),
                'array'   => is_array($v) && array_is_list($v),
                default   => false,
            };
            if ($ok) return true;
        }
        return false;
    }

    private static function typeWords(string|array $type): string
    {
        $w = ['string' => 'a string', 'integer' => 'a whole number', 'number' => 'a number', 'boolean' => 'true or false',
            'null' => 'null', 'object' => 'an object', 'array' => 'a list'];
        return implode(' or ', array_map(fn($t) => $w[$t] ?? $t, (array)$type));
    }

    private static function join(string $path, string $k): string
    {
        return $path === '' ? $k : "$path.$k";
    }

    /** A key the client sent, safe to name back. */
    private static function keyName(string $k): string
    {
        $k = preg_replace('/[^\x20-\x7e]/', '?', $k) ?? '?';
        return Redact::secretLike($k) ? '[removed]' : (strlen($k) > 60 ? substr($k, 0, 60) . '…' : $k);
    }
}
