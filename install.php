<?php
declare(strict_types=1);

/**
 * Anti Bypass standalone installer.
 * Open /install.php directly; does not depend on index.php routing or .htaccess rewrites.
 */
date_default_timezone_set('UTC');
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (int)($_SERVER['SERVER_PORT'] ?? 0) === 443;
ini_set('session.use_strict_mode', '1');
session_name('antibypass_session');
session_set_cookie_params(['lifetime'=>0, 'path'=>'/', 'secure'=>$isHttps, 'httponly'=>true, 'samesite'=>'Lax']);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();

require_once __DIR__ . '/lib.php';
$configFile = __DIR__ . '/config.php';

function installer_json(array $data, int $status=200): never {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}
function installer_body(): array {
    $v = json_decode(file_get_contents('php://input'), true);
    return is_array($v) ? $v : [];
}
function installer_error(string $message, int $status=400): never {
    installer_json(['ok'=>false, 'detail'=>$message], $status);
}

$action = (string)($_GET['action'] ?? '');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

// Installer is intentionally disabled after a valid installation.
if (is_file($configFile)) {
    try {
        require_once $configFile;
        $db = app_db();
        $hasUsers = $db->query("SHOW TABLES LIKE 'users'")->fetchColumn();
        if ($hasUsers && (int)$db->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) {
            if ($action !== '') installer_error('Anti Bypass is already installed. Please use the login page.', 409);
            header('Location: /login', true, 302);
            exit;
        }
    } catch (Throwable $e) {
        // An unreadable or incomplete config can be repaired by rerunning setup.
    }
}

if ($action === 'test-db' && $method === 'POST') {
    $b = installer_body();
    $host = trim((string)($b['host'] ?? ''));
    $name = trim((string)($b['dbname'] ?? ''));
    $user = trim((string)($b['dbuser'] ?? ''));
    $pass = (string)($b['dbpass'] ?? '');
    if ($host === '' || !preg_match('/^[A-Za-z0-9_]+$/', $name) || $user === '') installer_error('Please enter a valid database host, name and username.');
    try {
        new PDO('mysql:host='.$host.';dbname='.$name.';charset=utf8mb4', $user, $pass, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT=>8]);
        installer_json(['ok'=>true, 'message'=>'Database connection successful.']);
    } catch (Throwable $e) {
        error_log('Anti Bypass installer DB test: '.$e->getMessage());
        $detail = 'MySQL connection failed. ';
        if ($e instanceof PDOException) {
            $info = is_array($e->errorInfo ?? null) ? $e->errorInfo : [];
            $driverCode = (string)($info[1] ?? '');
            $state = (string)($info[0] ?? $e->getCode());
            if (str_contains(strtolower($e->getMessage()), 'could not find driver')) {
                $detail .= 'PHP PDO MySQL driver (pdo_mysql) is not enabled on this hosting account. Ask hosting support to enable it.';
            } elseif ($driverCode === '1045' || $state === '28000') {
                $detail .= 'MySQL rejected the username or password. In cPanel, use the complete database username (including account prefix) and reset/check its password.';
            } elseif ($driverCode === '1049') {
                $detail .= 'The database name was not found. Copy the exact database name from cPanel, including its account prefix.';
            } elseif ($driverCode === '1044') {
                $detail .= 'The MySQL user does not have permission to access this database. In cPanel → MySQL Databases, add the user to this database and grant ALL PRIVILEGES.';
            } elseif ($driverCode === '2002' || $driverCode === '2003' || $driverCode === '2005') {
                $detail .= 'The database host could not be reached or resolved. Check the DB host supplied by your hosting provider (often localhost, but not always).';
            } else {
                $detail .= 'Check the exact database host/name/user, database-user privileges, and whether the hosting server allows MySQL connections.';
            }
            $detail .= ' (SQLSTATE: '.preg_replace('/[^A-Za-z0-9]/', '', $state).'; MySQL code: '.preg_replace('/[^0-9]/', '', $driverCode).')';
        } else {
            $detail .= 'The PHP environment could not initialize the database connection. Ask hosting support to check PDO MySQL.';
        }
        installer_error($detail, 400);
    }
}

if ($action === 'finish' && $method === 'POST') {
    $b = installer_body();
    $host = trim((string)($b['host'] ?? ''));
    $name = trim((string)($b['dbname'] ?? ''));
    $dbUser = trim((string)($b['dbuser'] ?? ''));
    $dbPass = (string)($b['dbpass'] ?? '');
    $username = trim((string)($b['username'] ?? ''));
    $email = strtolower(trim((string)($b['email'] ?? '')));
    $password = (string)($b['password'] ?? '');
    $siteKey = trim((string)($b['hcaptcha_sitekey'] ?? ''));
    $secret = trim((string)($b['hcaptcha_secret'] ?? ''));

    if ($host === '' || !preg_match('/^[A-Za-z0-9_]+$/', $name) || $dbUser === '') installer_error('Invalid database details.');
    if (!preg_match('/^[A-Za-z0-9_.-]{3,80}$/', $username)) installer_error('Username must be 3–80 characters.');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) installer_error('Enter a valid email address.');
    if (strlen($password) < 10) installer_error('Admin password must be at least 10 characters.');

    $pdo = null;
    try {
        $pdo = new PDO('mysql:host='.$host.';dbname='.$name.';charset=utf8mb4', $dbUser, $dbPass, [
            PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES=>false
        ]);
        make_schema($pdo);
        if ((int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) installer_error('This database already contains users. Use an empty database or sign in to the existing installation.', 409);

        $pdo->beginTransaction();
        $q = $pdo->prepare("INSERT INTO users(username,email,password_hash,role,is_active,created_at) VALUES(?,?,?,'admin',1,UTC_TIMESTAMP())");
        $q->execute([$username, $email, password_hash($password, PASSWORD_DEFAULT)]);
        $userId = (int)$pdo->lastInsertId();

        // Preserve legacy rows in an older PHP installation by assigning them to the first admin.
        foreach (['urls','redirects','visits','blocked_ips','api_keys','link_sessions'] as $table) {
            $pdo->exec('UPDATE '.$table.' SET user_id='.$userId.' WHERE user_id IS NULL');
        }
        try {
            $legacy = $pdo->query("SELECT value_json FROM settings WHERE setting_key='shortener'")->fetchColumn();
            if ($legacy) {
                $q = $pdo->prepare("INSERT INTO user_settings(user_id,setting_key,value_json) VALUES(?,'shortener',?) ON DUPLICATE KEY UPDATE value_json=VALUES(value_json)");
                $q->execute([$userId, $legacy]);
            }
        } catch (Throwable $ignored) {}

        $scheme = $isHttps ? 'https' : 'http';
        $baseUrl = $scheme.'://'.($_SERVER['HTTP_HOST'] ?? 'localhost');
        $config = "<?php\n".
            "define('DB_HOST',".var_export($host,true).");\n".
            "define('DB_NAME',".var_export($name,true).");\n".
            "define('DB_USER',".var_export($dbUser,true).");\n".
            "define('DB_PASS',".var_export($dbPass,true).");\n".
            "define('HCAPTCHA_SECRET',".var_export($secret,true).");\n".
            "define('HCAPTCHA_SITEKEY',".var_export($siteKey,true).");\n".
            "define('BASE_URL',".var_export($baseUrl,true).");\n";
        $tempConfig = $configFile.'.tmp';
        if (file_put_contents($tempConfig, $config, LOCK_EX) === false || !rename($tempConfig, $configFile)) {
            @unlink($tempConfig);
            throw new RuntimeException('Could not write config.php. Allow PHP to write to the application folder and retry.');
        }
        @chmod($configFile, 0600);
        $pdo->commit();

        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        installer_json(['ok'=>true, 'redirect'=>'/dashboard']);
    } catch (Throwable $e) {
        if ($pdo instanceof PDO && $pdo->inTransaction()) $pdo->rollBack();
        error_log('Anti Bypass installer: '.$e->getMessage());
        if ($e instanceof PDOException) {
            $info = is_array($e->errorInfo ?? null) ? $e->errorInfo : [];
            $state = (string)($info[0] ?? $e->getCode());
            $driverCode = (string)($info[1] ?? '');
            $driverMessage = trim((string)($info[2] ?? $e->getMessage()));
            // Return a concise SQL diagnostic so shared-hosting failures can be fixed precisely.
            $driverMessage = preg_replace('/\\s+/', ' ', $driverMessage);
            $driverMessage = substr($driverMessage, 0, 260);
            installer_error('Database setup failed (SQLSTATE '.preg_replace('/[^A-Za-z0-9]/', '', $state).', MySQL '.preg_replace('/[^0-9]/', '', $driverCode).'): '.$driverMessage.'. Check the PHP error log for the full details.', 500);
        }
        installer_error($e->getMessage(), 500);
    }
}

if ($action !== '') installer_error('Unknown installer action.', 404);
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anti Bypass — Installation</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;background:radial-gradient(ellipse at 10% 10%,#182444,transparent 45%),#080b14;color:#edf3ff;font:15px system-ui}.card{width:min(100%,480px);padding:30px;border:1px solid #283650;border-radius:20px;background:#101827;box-shadow:0 24px 80px #0008}.mark{width:48px;height:48px;display:grid;place-items:center;border-radius:14px;background:linear-gradient(135deg,#14c9e8,#7865f5);color:#07101b;font-weight:900;font-size:21px}h1{margin:18px 0 5px;font-size:25px}.muted{color:#91a0bb;line-height:1.6}.steps{display:flex;gap:8px;margin:22px 0}.pill{padding:7px 11px;border-radius:30px;background:#1b2940;color:#91a0bb;font-size:12px}.pill.active{background:#073849;color:#55def2}.field{margin:13px 0}.field label{display:block;margin-bottom:6px;color:#aebbd0;font-size:12px}.field input{width:100%;padding:12px;border:1px solid #2b3b57;border-radius:10px;background:#0b1220;color:#fff;font:inherit;outline:none}.field input:focus{border-color:#16c7e4}button{width:100%;padding:13px;border:0;border-radius:10px;background:linear-gradient(110deg,#13bcd8,#7865f5);color:white;font-weight:800;font-size:14px;cursor:pointer;margin-top:12px}button:disabled{opacity:.6;cursor:wait}.secondary{background:#1b2940}.error{color:#ff7187;font-size:13px;margin-top:12px;min-height:18px}.note{padding:10px 12px;border-radius:9px;background:#14263b;color:#9fb5d2;font-size:12px;line-height:1.5;margin:12px 0}
</style></head><body><main class="card"><div class="mark">AB</div><h1>Welcome to Anti Bypass</h1><p class="muted">Configure your MySQL database and create the first administrator account.</p>
<div class="steps"><span id="p1" class="pill active">1. Database</span><span id="p2" class="pill">2. Admin account</span></div>
<section id="db-step">
<div class="field"><label for="host">Database Host</label><input id="host" value="localhost" autocomplete="off"></div>
<div class="field"><label for="dbname">Database Name</label><input id="dbname" placeholder="cpaneluser_antibypass" autocomplete="off"></div>
<div class="field"><label for="dbuser">Database Username</label><input id="dbuser" placeholder="cpaneluser_dbuser" autocomplete="username"></div>
<div class="field"><label for="dbpass">Database Password</label><input id="dbpass" type="password" autocomplete="new-password"></div>
<div class="note">Create the database and database user in cPanel first, and assign the user to the database with required privileges. Tables are created automatically.</div>
<button id="test" type="button" onclick="testDatabase()">Test Database &amp; Continue</button>
</section>
<section id="admin-step" hidden>
<div class="field"><label for="username">Admin Username</label><input id="username" autocomplete="username" placeholder="Your username"></div>
<div class="field"><label for="email">Admin Email</label><input id="email" type="email" autocomplete="email" placeholder="you@example.com"></div>
<div class="field"><label for="password">Admin Password</label><input id="password" type="password" autocomplete="new-password" placeholder="At least 10 characters"></div>
<div class="field"><label for="confirm">Confirm Password</label><input id="confirm" type="password" autocomplete="new-password"></div>
<div class="field"><label for="hsite">hCaptcha Site Key (optional)</label><input id="hsite" autocomplete="off"></div>
<div class="field"><label for="hsecret">hCaptcha Secret Key (optional)</label><input id="hsecret" type="password" autocomplete="new-password"></div>
<div class="note">This first account will have Admin privileges. Passwords are stored as secure password hashes.</div>
<button id="finish" type="button" onclick="finishSetup()">Create Admin &amp; Finish Setup</button>
<button class="secondary" type="button" onclick="backToDatabase()">Back</button>
</section><div id="err" class="error" role="alert"></div></main>
<script>
let database = {};
async function postAction(action, payload) {
  const response = await fetch('/install.php?action='+encodeURIComponent(action), {
    method:'POST', headers:{'Content-Type':'application/json','Accept':'application/json'},
    body:JSON.stringify(payload), cache:'no-store', credentials:'same-origin'
  });
  const raw = await response.text();
  let data;
  try { data = JSON.parse(raw); }
  catch (_) { throw new Error('Installer endpoint returned HTTP '+response.status+'. Make sure install.php is uploaded in the website root and PHP is enabled for it.'); }
  if (!response.ok || !data.ok) throw new Error(data.detail || 'Installation request failed.');
  return data;
}
async function testDatabase() {
  const button=document.getElementById('test'), error=document.getElementById('err');
  database={host:document.getElementById('host').value.trim(),dbname:document.getElementById('dbname').value.trim(),dbuser:document.getElementById('dbuser').value.trim(),dbpass:document.getElementById('dbpass').value};
  if(!database.host||!database.dbname||!database.dbuser){error.textContent='Please fill database host, name and username.';return;}
  button.disabled=true;button.textContent='Testing connection...';error.textContent='';
  try { await postAction('test-db',database);document.getElementById('db-step').hidden=true;document.getElementById('admin-step').hidden=false;document.getElementById('p1').classList.remove('active');document.getElementById('p2').classList.add('active'); }
  catch(e){error.textContent=e.message;}
  finally{button.disabled=false;button.textContent='Test Database & Continue';}
}
function backToDatabase(){document.getElementById('admin-step').hidden=true;document.getElementById('db-step').hidden=false;document.getElementById('p2').classList.remove('active');document.getElementById('p1').classList.add('active');}
async function finishSetup(){
  const button=document.getElementById('finish'),error=document.getElementById('err');
  const username=document.getElementById('username').value.trim(),email=document.getElementById('email').value.trim(),password=document.getElementById('password').value,confirm=document.getElementById('confirm').value;
  if(!username||!email||!password){error.textContent='Please fill all admin fields.';return;}
  if(password.length<10){error.textContent='Password must be at least 10 characters.';return;}
  if(password!==confirm){error.textContent='Passwords do not match.';return;}
  button.disabled=true;button.textContent='Installing...';error.textContent='';
  try {
    const result=await postAction('finish',{...database,username,email,password,hcaptcha_sitekey:document.getElementById('hsite').value.trim(),hcaptcha_secret:document.getElementById('hsecret').value.trim()});
    window.location.href=result.redirect||'/dashboard';
  } catch(e){error.textContent=e.message;}
  finally{button.disabled=false;button.textContent='Create Admin & Finish Setup';}
}
</script></body></html>