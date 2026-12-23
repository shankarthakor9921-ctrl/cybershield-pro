<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function respond(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function database(): PDO
{
    $host = getenv('DB_HOST') ?: 'mysql';
    $port = getenv('DB_PORT') ?: '3306';
    $name = getenv('MYSQL_DATABASE') ?: 'cybershield';
    $user = getenv('MYSQL_USER') ?: '';
    $password = getenv('MYSQL_PASSWORD') ?: '';
    if ($user === '' || $password === '') {
        throw new RuntimeException('Database credentials are not configured.');
    }
    $dsn = 'mysql:host=' . $host . ';port=' . $port . ';dbname=' . $name . ';charset=utf8mb4';
    return new PDO($dsn, $user, $password, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 5,
    ]);
}

$expected = getenv('DATA_API_SHARED_TOKEN') ?: '';
$provided = $_SERVER['HTTP_X_INTERNAL_TOKEN'] ?? '';
if (strlen($expected) < 32 || !hash_equals($expected, $provided)) {
    respond(401, ['error' => 'Internal service authentication failed.']);
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

try {
    $pdo = database();
    if ($path === '/health' && $method === 'GET') {
        $pdo->query('SELECT 1');
        respond(200, ['status' => 'ok', 'service' => 'php-mysql-data-api']);
    }

    if ($path !== '/workspace') {
        respond(404, ['error' => 'Data API route not found.']);
    }

    $workspaceId = getenv('WORKSPACE_ID') ?: 'default';
    if (strlen($workspaceId) > 120) {
        respond(500, ['error' => 'Configured workspace ID exceeds 120 characters.']);
    }

    if ($method === 'GET') {
        $query = $pdo->prepare('SELECT state_json, version, updated_at FROM workspace_snapshots WHERE workspace_id = ?');
        $query->execute([$workspaceId]);
        $row = $query->fetch();
        if (!$row) {
            respond(200, ['workspace' => null, 'version' => 0, 'updated_at' => null]);
        }
        $workspace = json_decode($row['state_json'], true, 512, JSON_THROW_ON_ERROR);
        respond(200, ['workspace' => $workspace, 'version' => (int) $row['version'], 'updated_at' => $row['updated_at']]);
    }

    if ($method !== 'PUT') {
        respond(405, ['error' => 'Method not allowed.']);
    }

    $contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
    if ($contentLength > 10 * 1024 * 1024) {
        respond(413, ['error' => 'Workspace snapshot exceeds the 10 MB limit.']);
    }
    $raw = file_get_contents('php://input', false, null, 0, 10 * 1024 * 1024 + 1);
    if ($raw === false || strlen($raw) > 10 * 1024 * 1024) {
        respond(413, ['error' => 'Workspace snapshot exceeds the 10 MB limit.']);
    }
    $body = json_decode($raw, true);
    $workspace = is_array($body) ? ($body['workspace'] ?? null) : null;
    if (!is_array($workspace)) {
        respond(400, ['error' => 'The workspace property must be a JSON object.']);
    }

    $encoded = json_encode($workspace, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    $counts = [
        'events' => is_array($workspace['events'] ?? null) ? count($workspace['events']) : 0,
        'incidents' => is_array($workspace['incidents'] ?? null) ? count($workspace['incidents']) : 0,
        'assets' => is_array($workspace['assets'] ?? null) ? count($workspace['assets']) : 0,
        'vulnerabilities' => is_array($workspace['vulnerabilities'] ?? null) ? count($workspace['vulnerabilities']) : 0,
        'indicators' => is_array($workspace['indicators'] ?? null) ? count($workspace['indicators']) : 0,
    ];

    $pdo->beginTransaction();
    $save = $pdo->prepare(
        'INSERT INTO workspace_snapshots (workspace_id, state_json, version, updated_at)
         VALUES (?, ?, 1, UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE state_json = VALUES(state_json), version = version + 1, updated_at = UTC_TIMESTAMP()'
    );
    $save->execute([$workspaceId, $encoded]);
    $audit = $pdo->prepare(
        'INSERT INTO workspace_audit (workspace_id, action, event_count, incident_count, asset_count, vulnerability_count, indicator_count)
         VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    $audit->execute([$workspaceId, 'workspace_snapshot_saved', $counts['events'], $counts['incidents'], $counts['assets'], $counts['vulnerabilities'], $counts['indicators']]);
    $query = $pdo->prepare('SELECT version, updated_at FROM workspace_snapshots WHERE workspace_id = ?');
    $query->execute([$workspaceId]);
    $saved = $query->fetch();
    $pdo->commit();

    respond(200, ['saved' => true, 'version' => (int) $saved['version'], 'updated_at' => $saved['updated_at'], 'counts' => $counts]);
} catch (Throwable $error) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('CyberShield data API failure: ' . get_class($error));
    respond(503, ['error' => 'Database service is unavailable or could not store the workspace.']);
}

