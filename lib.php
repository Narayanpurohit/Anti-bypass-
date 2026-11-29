<?php
declare(strict_types=1);
function app_db(): PDO {
 static $pdo=null; static $statusReady=false;
 if(!$pdo)$pdo=new PDO('mysql:host='.DB_HOST.';dbname='.DB_NAME.';charset=utf8mb4',DB_USER,DB_PASS,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
 if(!$statusReady){$q=$pdo->query("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='status'");if(!(int)$q->fetchColumn()){$pdo->exec("ALTER TABLE users ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active'");$pdo->exec("UPDATE users SET status='suspended' WHERE is_active=0 AND status='active'");}$statusReady=true;}
 return $pdo;
}
function json_out($data,int $status=200):never{http_response_code($status);header('Content-Type: application/json; charset=utf-8');echo json_encode($data,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);exit;}
function request_body():array{$d=json_decode(file_get_contents('php://input'),true);return is_array($d)?$d:[];}
function fail(string $m,int $s=400):never{json_out(['detail'=>$m],$s);}
function esc(string $v):string{return htmlspecialchars($v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function valid_url(string $u):bool{$p=parse_url($u);return is_array($p)&&in_array(strtolower($p['scheme']??''),['http','https'],true)&&!empty($p['host']);}
function request_ip():string{return $_SERVER['REMOTE_ADDR']??'0.0.0.0';}
function make_token(int $n=8):string{$c='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';$v='';for($i=0;$i<$n;$i++)$v.=$c[random_int(0,strlen($c)-1)];return $v;}
function make_schema(PDO $p):void{
$sqls=[
"CREATE TABLE IF NOT EXISTS users(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,username VARCHAR(80) NOT NULL UNIQUE,email VARCHAR(190) NOT NULL UNIQUE,password_hash VARCHAR(255) NOT NULL,role VARCHAR(20) NOT NULL DEFAULT 'user',is_active TINYINT(1) NOT NULL DEFAULT 1,status VARCHAR(20) NOT NULL DEFAULT 'active',created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,last_login DATETIME NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS urls(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,token VARCHAR(62) NOT NULL UNIQUE,label VARCHAR(190) NOT NULL DEFAULT '',target_url TEXT NOT NULL,captcha_enabled TINYINT(1) NOT NULL DEFAULT 1,active TINYINT(1) NOT NULL DEFAULT 1,clicks BIGINT UNSIGNED NOT NULL DEFAULT 0,visits BIGINT UNSIGNED NOT NULL DEFAULT 0,blocked BIGINT UNSIGNED NOT NULL DEFAULT 0,bots BIGINT UNSIGNED NOT NULL DEFAULT 0,captcha_fails BIGINT UNSIGNED NOT NULL DEFAULT 0,last_visit DATETIME NULL,created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_urls_user_created(user_id,created)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS redirects(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,token VARCHAR(32) NOT NULL UNIQUE,url TEXT NOT NULL,api_key VARCHAR(100) NULL,label VARCHAR(190) NOT NULL DEFAULT '',source VARCHAR(30) NOT NULL DEFAULT 'api',permanent TINYINT(1) NOT NULL DEFAULT 1,expires DATETIME NULL,created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,clicks BIGINT UNSIGNED NOT NULL DEFAULT 0,visits BIGINT UNSIGNED NOT NULL DEFAULT 0,blocked BIGINT UNSIGNED NOT NULL DEFAULT 0,bots BIGINT UNSIGNED NOT NULL DEFAULT 0,captcha_fails BIGINT UNSIGNED NOT NULL DEFAULT 0,last_visit DATETIME NULL,INDEX idx_redirects_user_created(user_id,created),INDEX idx_redirects_expiry(expires)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS visits(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,token VARCHAR(62) NOT NULL,ip VARCHAR(45) NOT NULL,ua TEXT,device VARCHAR(30),browser VARCHAR(30),os VARCHAR(30),referer TEXT,status VARCHAR(30) NOT NULL,reason VARCHAR(255) NOT NULL DEFAULT '',ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_visits_user_ts(user_id,ts),INDEX idx_visits_token_ts(token,ts),INDEX idx_visits_status(status)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS link_sessions(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,sid VARCHAR(100) NOT NULL UNIQUE,token VARCHAR(62) NOT NULL,target TEXT NOT NULL,expires DATETIME NOT NULL,ip VARCHAR(45) NOT NULL,used TINYINT(1) NOT NULL DEFAULT 0,INDEX idx_link_sessions_expiry(expires)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS blocked_ips(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,ip VARCHAR(45) NOT NULL,reason VARCHAR(255) NOT NULL DEFAULT '',ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE KEY uq_block_user_ip(user_id,ip)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS api_keys(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,api_key VARCHAR(100) NOT NULL UNIQUE,label VARCHAR(190) NOT NULL DEFAULT '',active TINYINT(1) NOT NULL DEFAULT 1,usage_count BIGINT UNSIGNED NOT NULL DEFAULT 0,created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,last_used DATETIME NULL,INDEX idx_api_keys_user(user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS user_settings(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NOT NULL,setting_key VARCHAR(100) NOT NULL,value_json LONGTEXT NOT NULL,UNIQUE KEY uq_user_setting(user_id,setting_key)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
];
foreach($sqls as $sql)$p->exec($sql);
$q=$p->prepare("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='status'");$q->execute();if(!(int)$q->fetchColumn()){$p->exec("ALTER TABLE users ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active' AFTER role");$p->exec("UPDATE users SET status=IF(is_active=1,'active','suspended')");}
$cols=['users'=>['status'=>"VARCHAR(20) NOT NULL DEFAULT 'active'"],'urls'=>['user_id'=>'BIGINT UNSIGNED NULL'],'redirects'=>['user_id'=>'BIGINT UNSIGNED NULL'],'visits'=>['user_id'=>'BIGINT UNSIGNED NULL'],'blocked_ips'=>['user_id'=>'BIGINT UNSIGNED NULL'],'api_keys'=>['user_id'=>'BIGINT UNSIGNED NULL'],'link_sessions'=>['user_id'=>'BIGINT UNSIGNED NULL']];
foreach($cols as $table=>$items)foreach($items as $col=>$def){$q=$p->prepare("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");$q->execute([$table,$col]);if(!(int)$q->fetchColumn())$p->exec("ALTER TABLE ".$table." ADD COLUMN ".$col." ".$def);}
 $p->exec("UPDATE users SET status='suspended' WHERE is_active=0 AND status='active'");
 $p->exec("UPDATE users SET is_active=0 WHERE status IN ('suspended','pending','banned')");
 // Older single-admin schemas used a globally unique IP. Make the blocklist user-scoped.
 $idx=$p->query("SHOW INDEX FROM blocked_ips")->fetchAll();$hasComposite=false;$singleIp=[];
 foreach($idx as $row){if($row['Key_name']==='uq_block_user_ip')$hasComposite=true;if((int)$row['Non_unique']===0&&$row['Column_name']==='ip'&&$row['Key_name']!=='PRIMARY')$singleIp[$row['Key_name']]=true;}
 foreach(array_keys($singleIp) as $key)$p->exec("ALTER TABLE blocked_ips DROP INDEX ".$key);
 if(!$hasComposite)$p->exec("ALTER TABLE blocked_ips ADD UNIQUE KEY uq_block_user_ip(user_id,ip)");
}

function ensure_user_status_schema():void{static $done=false;if($done)return;$p=app_db();$q=$p->query("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='status'");if(!(int)$q->fetchColumn()){$p->exec("ALTER TABLE users ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active' AFTER role");$p->exec("UPDATE users SET status=IF(is_active=1,'active','suspended')");}$done=true;}
function session_user():?array{if(empty($_SESSION['user_id']))return null;$q=app_db()->prepare('SELECT id,username,email,role,is_active,status FROM users WHERE id=? LIMIT 1');$q->execute([(int)$_SESSION['user_id']]);$u=$q->fetch();if(!$u||!(int)$u['is_active']||(($u['status']??'active')!=='active')){$_SESSION=[];session_regenerate_id(true);return null;}return $u;}
function require_user():array{$u=session_user();if(!$u)fail('Please log in to continue.',401);return $u;}
function require_admin(array $u):void{if(($u['role']??'')!=='admin')fail('Admin permission required.',403);}
function admin_scope(array $u):bool{$all=($_GET['scope']??'')==='all';if($all)require_admin($u);return $all;}
function device_info(string $ua):array{$v=strtolower($ua);$device=preg_match('/iphone|android|mobile|blackberry/',$v)?'Mobile':(preg_match('/ipad|tablet/',$v)?'Tablet':'Desktop');$browser=str_contains($v,'edg')?'Edge':(str_contains($v,'chrome')?'Chrome':(str_contains($v,'firefox')?'Firefox':(str_contains($v,'safari')?'Safari':'Other')));$os=str_contains($v,'windows')?'Windows':(str_contains($v,'android')?'Android':(str_contains($v,'iphone')||str_contains($v,'ipad')?'iOS':(str_contains($v,'linux')?'Linux':'Other')));return ['device'=>$device,'browser'=>$browser,'os'=>$os];}
function record_visit(string $token,string $status,string $reason=''):void{$p=app_db();$q=$p->prepare('SELECT user_id FROM urls WHERE token=? UNION ALL SELECT user_id FROM redirects WHERE token=? LIMIT 1');$q->execute([$token,$token]);$owner=$q->fetchColumn();$ua=$_SERVER['HTTP_USER_AGENT']??'';$d=device_info($ua);$q=$p->prepare('INSERT INTO visits(user_id,token,ip,ua,device,browser,os,referer,status,reason,ts) VALUES(?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP())');$q->execute([$owner,$token,request_ip(),$ua,$d['device'],$d['browser'],$d['os'],$_SERVER['HTTP_REFERER']??'',$status,$reason]);$col=['success'=>'visits','blocked'=>'blocked','bot'=>'bots','captcha_fail'=>'captcha_fails','captcha_pending'=>'clicks'][$status]??null;if($col)foreach(['urls','redirects'] as $tb){$q=$p->prepare("UPDATE ".$tb." SET ".$col."=".$col."+1,last_visit=UTC_TIMESTAMP() WHERE token=?");$q->execute([$token]);}}
function bot_check():array{$ua=$_SERVER['HTTP_USER_AGENT']??'';$v=strtolower($ua);$patterns=['bot','crawl','spider','slurp','googlebot','bingbot','python-requests','curl','wget','scrapy','selenium','puppeteer','playwright','httpx','requests','urllib','semrush','facebookexternalhit','twitterbot','whatsapp','telegram','discordbot','lighthouse','uptimerobot'];if($ua===''||strlen($ua)<20)return [true,'Missing or short User-Agent'];foreach($patterns as $x)if(str_contains($v,$x))return [true,'UA pattern: '.$x];if(!str_starts_with($ua,'Mozilla/')||empty($_SERVER['HTTP_ACCEPT'])||empty($_SERVER['HTTP_ACCEPT_LANGUAGE']))return [true,'Incomplete browser headers'];return [false,''];}
function get_user_setting(int $uid,string $key):?array{$q=app_db()->prepare('SELECT value_json FROM user_settings WHERE user_id=? AND setting_key=?');$q->execute([$uid,$key]);$v=$q->fetchColumn();return $v?json_decode($v,true):null;}
function put_user_setting(int $uid,string $key,array $v):void{$q=app_db()->prepare('INSERT INTO user_settings(user_id,setting_key,value_json) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value_json=VALUES(value_json)');$q->execute([$uid,$key,json_encode($v)]);}
function apply_shortener(string $url,int $uid):string{$c=get_user_setting($uid,'shortener');if(!$c||empty($c['enabled'])||empty($c['shortener_url'])||empty($c['shortener_api_key']))return $url;$ch=curl_init(rtrim($c['shortener_url'],'/').'?'.http_build_query(['api'=>$c['shortener_api_key'],'url'=>$url,'format'=>'json']));curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>10]);$r=curl_exec($ch);$err=curl_error($ch);curl_close($ch);if($r===false)fail('Shortener API failed: '.$err,502);$d=json_decode($r,true);if(!is_array($d)||($d['status']??'')!=='success'||empty($d['shortenedUrl']))fail('Shortener returned an error.',400);return $d['shortenedUrl'];}
function global_hcaptcha_config():array{$q=app_db()->query("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1");$adminId=(int)$q->fetchColumn();$saved=$adminId?get_user_setting($adminId,'global_hcaptcha'):null;return ['sitekey'=>(string)($saved['sitekey']??(defined('HCAPTCHA_SITEKEY')?HCAPTCHA_SITEKEY:'')),'secret'=>(string)($saved['secret']??(defined('HCAPTCHA_SECRET')?HCAPTCHA_SECRET:''))];}
function captcha_valid(string $v):bool{$cfg=global_hcaptcha_config();if($cfg['secret']==='')return false;$ch=curl_init('https://api.hcaptcha.com/siteverify');curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>http_build_query(['secret'=>$cfg['secret'],'response'=>$v,'remoteip'=>request_ip()]),CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>12]);$r=curl_exec($ch);curl_close($ch);$d=json_decode((string)$r,true);return is_array($d)&&!empty($d['success']);}
function render_verify(string $token,string $endpoint):never{
    $cfg=global_hcaptcha_config();
    $site=esc($cfg['sitekey']);
    $t=json_encode($token,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);
    $ep=json_encode($endpoint,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);
    $html= <<<'HTML'
!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0,viewport-fit=cover"/>
<meta name="theme-color" content="#060810"/>
<title>Verify — TeamDev</title>
<script src="https://js.hcaptcha.com/1/api.js" async defer></script>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet"/>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#060810;--card:#0b0d18;--border:#181d2e;--border2:#222840;
  --cyan:#00d4ff;--violet:#8b5cf6;--green:#00e5a0;--red:#ff4d6d;
  --text:#dde4f0;--muted:#4a5470;
  --mono:'Space Mono',monospace;--sans:'DM Sans',sans-serif;
}
html{height:100%;background:var(--bg)}
body{min-height:100vh;background:var(--bg);color:var(--text);font-family:var(--sans);
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  padding:20px;padding-bottom:max(20px,env(safe-area-inset-bottom));position:relative;overflow:hidden;}
body::before{content:'';position:fixed;inset:0;
  background:radial-gradient(ellipse 80% 60% at 20% 10%,rgba(139,92,246,.09) 0%,transparent 60%),
    radial-gradient(ellipse 60% 50% at 80% 90%,rgba(0,212,255,.07) 0%,transparent 60%);
  pointer-events:none;z-index:0;}
body::after{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(0,212,255,.018) 1px,transparent 1px),linear-gradient(90deg,rgba(0,212,255,.018) 1px,transparent 1px);
  background-size:52px 52px;pointer-events:none;z-index:0;}
.glow-orb{position:fixed;bottom:-20%;right:-10%;width:55%;height:55%;
  background:radial-gradient(ellipse,rgba(0,212,255,.06) 0%,transparent 65%);pointer-events:none;z-index:0;}
.wrap{position:relative;z-index:1;width:100%;max-width:400px;animation:slideIn .6s cubic-bezier(.16,1,.3,1) both;}
@keyframes slideIn{from{opacity:0;transform:translateY(28px)}to{opacity:1;transform:none}}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:24px;}
.brand-logo{width:42px;height:42px;background:linear-gradient(135deg,rgba(0,212,255,.15),rgba(139,92,246,.15));
  border:1px solid rgba(0,212,255,.25);border-radius:12px;display:flex;align-items:center;justify-content:center;
  animation:logoPulse 3s ease-in-out infinite;}
@keyframes logoPulse{0%,100%{box-shadow:0 0 0 0 rgba(0,212,255,.2)}50%{box-shadow:0 0 0 8px rgba(0,212,255,.0)}}
.brand-name{font-size:20px;font-weight:800;letter-spacing:-.3px;
  background:linear-gradient(135deg,#fff 30%,var(--cyan));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;}
.card{background:var(--card);border:1px solid var(--border);border-radius:20px;padding:28px 24px;
  box-shadow:0 0 0 1px rgba(255,255,255,.025),0 28px 64px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.03);}
.status-pill{display:inline-flex;align-items:center;gap:6px;background:rgba(0,212,255,.07);
  border:1px solid rgba(0,212,255,.16);border-radius:100px;padding:4px 12px;
  font-family:var(--mono);font-size:9px;color:var(--cyan);letter-spacing:.12em;text-transform:uppercase;margin-bottom:16px;}
.pill-dot{width:5px;height:5px;background:var(--cyan);border-radius:50%;animation:blink 1.5s ease-in-out infinite;}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.1}}
h1{font-size:22px;font-weight:800;letter-spacing:-.3px;margin-bottom:6px;
  background:linear-gradient(135deg,#fff 25%,var(--cyan));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;}
.sub{font-size:12px;color:var(--muted);font-family:var(--mono);line-height:1.65;margin-bottom:22px;}
.checks{display:flex;flex-direction:column;gap:7px;margin-bottom:22px;}
.check-item{display:flex;align-items:center;gap:9px;padding:9px 13px;border-radius:10px;
  border:1px solid var(--border);background:rgba(255,255,255,.018);
  font-family:var(--mono);font-size:11px;color:var(--muted);transition:all .3s ease;}
.check-item.done{border-color:rgba(0,229,160,.3);color:var(--green);background:rgba(0,229,160,.04);}
.check-item.active{border-color:rgba(0,212,255,.3);color:var(--cyan);background:rgba(0,212,255,.04);}
.check-icon{font-size:13px;flex-shrink:0;width:16px;text-align:center;}
.spin{display:inline-block;animation:spin .7s linear infinite;}
@keyframes spin{to{transform:rotate(360deg)}}
.captcha-wrap{display:flex;justify-content:center;margin-bottom:18px;}
#verify-btn{width:100%;padding:13px;border-radius:12px;border:none;
  background:linear-gradient(135deg,var(--cyan),var(--violet));color:#fff;
  font-family:var(--sans);font-weight:700;font-size:14px;cursor:pointer;
  transition:all .25s;box-shadow:0 4px 20px rgba(0,212,255,.18);letter-spacing:.03em;position:relative;overflow:hidden;}
#verify-btn::before{content:'';position:absolute;inset:0;background:linear-gradient(135deg,rgba(255,255,255,.15),transparent);opacity:0;transition:opacity .25s;}
#verify-btn:hover:not(:disabled)::before{opacity:1}
#verify-btn:hover:not(:disabled){transform:translateY(-1px);box-shadow:0 8px 28px rgba(0,212,255,.3);}
#verify-btn:disabled{opacity:.3;cursor:not-allowed;}
.warning-bar{display:flex;align-items:center;gap:7px;margin-top:14px;padding:9px 12px;border-radius:8px;
  background:rgba(255,77,109,.05);border:1px solid rgba(255,77,109,.15);font-family:var(--mono);font-size:10px;color:var(--red);}
#loading{position:fixed;inset:0;z-index:50;background:var(--bg);
  display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;
  opacity:0;pointer-events:none;transition:opacity .3s;}
#loading.show{opacity:1;pointer-events:all;}
.ring{width:48px;height:48px;border:2px solid var(--border2);border-top-color:var(--cyan);border-radius:50%;animation:spin .75s linear infinite;}
.load-label{font-family:var(--mono);font-size:10px;color:var(--muted);letter-spacing:.14em;text-transform:uppercase;}
.progress-track{width:180px;height:1.5px;background:var(--border2);border-radius:2px;overflow:hidden;}
.progress-fill{height:100%;width:0%;background:linear-gradient(90deg,var(--cyan),var(--violet));transition:width .45s cubic-bezier(.16,1,.3,1);}
#error-screen{display:none;position:fixed;inset:0;z-index:60;flex-direction:column;align-items:center;justify-content:center;
  background:var(--bg);gap:12px;padding:24px;text-align:center;}
#error-screen.show{display:flex;}
#error-screen h2{color:var(--red);font-size:20px;font-weight:800;}
#error-screen p{color:var(--muted);font-size:12px;max-width:280px;font-family:var(--mono);line-height:1.6;}
.retry-btn{padding:10px 24px;border-radius:10px;border:1px solid var(--border2);background:transparent;
  color:var(--text);font-family:var(--sans);font-size:13px;font-weight:600;cursor:pointer;transition:all .2s;margin-top:6px;}
.retry-btn:hover{border-color:var(--cyan);color:var(--cyan);}
@media(max-width:480px){.card{padding:22px 16px;}h1{font-size:20px;}}
</style>
</head>
<body>
<div class="glow-orb"></div>
<div id="loading">
  <div class="ring"></div>
  <div class="load-label" id="load-msg">Validating...</div>
  <div class="progress-track"><div class="progress-fill" id="progress-fill"></div></div>
</div>
<div id="error-screen">
  <svg width="48" height="48" viewBox="0 0 48 48" fill="none">
    <circle cx="24" cy="24" r="23" stroke="#ff4d6d" stroke-width="1.5"/>
    <path d="M24 14v12M24 32v2" stroke="#ff4d6d" stroke-width="2" stroke-linecap="round"/>
  </svg>
  <h2>Access Denied</h2>
  <p id="error-msg">Verification failed. Please try again.</p>
  <button class="retry-btn" onclick="location.reload()">↺ Try Again</button>
</div>
<div class="wrap" id="verify-wrap">
  <div class="brand">
    <div class="brand-logo">
      <svg width="22" height="22" viewBox="0 0 36 36" fill="none">
        <path d="M18 3L4 9V21C4 28.8 10.4 35.3 18 37C25.6 35.3 32 28.8 32 21V9L18 3Z"
              fill="rgba(0,212,255,0.08)" stroke="#00d4ff" stroke-width="1.5" stroke-linejoin="round"/>
        <path d="M12 18L16 22L24 14" stroke="#00d4ff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
    </div>
    <span class="brand-name">TeamDev</span>
  </div>
  <div class="card">
    <div class="status-pill"><span class="pill-dot"></span>Security Check</div>
    <h1>Verify Access</h1>
    <p class="sub">Complete the captcha below to continue.<br>Automated bots are not permitted.</p>
    <div class="checks">
      <div class="check-item done"><span class="check-icon">✓</span><span>Connection secured</span></div>
      <div class="check-item active" id="check-captcha"><span class="check-icon"><span class="spin">⟳</span></span><span>Human verification</span></div>
      <div class="check-item" id="check-access"><span class="check-icon">○</span><span>Access grant</span></div>
    </div>
    <div class="captcha-wrap">
      <div class="h-captcha" data-sitekey="__SITEKEY__" data-callback="onCaptchaSolved" data-theme="dark"></div>
    </div>
    <button id="verify-btn" disabled onclick="doVerify()">Continue</button>
    <div class="warning-bar"><span>⚠</span><span>Automated access is strictly blocked.</span></div>
  </div>
</div>
<script>
document.addEventListener('contextmenu', e => e.preventDefault());
document.addEventListener('keydown', e => {
  if (e.key === 'F12' || (e.ctrlKey && e.shiftKey && 'IJC'.includes(e.key)) || (e.ctrlKey && e.key === 'U'))
    e.preventDefault();
});
let _captchaToken = null;
function onCaptchaSolved(token) {
  _captchaToken = token;
  document.getElementById('verify-btn').disabled = false;
  const c = document.getElementById('check-captcha');
  c.className = 'check-item done';
  c.innerHTML = '<span class="check-icon">✓</span><span>Human verified</span>';
}
const STEPS = [
  [15, 'Validating token...'],
  [35, 'Checking permissions...'],
  [55, 'Establishing tunnel...'],
  [75, 'Loading content...'],
  [92, 'Finalizing...'],
  [100,'Access granted'],
];
function setProgress(pct, msg) {
  document.getElementById('progress-fill').style.width = pct + '%';
  document.getElementById('load-msg').textContent = msg;
}
async function doVerify() {
  if (!_captchaToken) return;
  document.getElementById('verify-btn').disabled = true;
  document.getElementById('verify-btn').textContent = 'Verifying...';
  document.getElementById('verify-wrap').style.opacity = '0';
  document.getElementById('verify-wrap').style.transition = 'opacity .3s';
  setTimeout(() => {
    document.getElementById('verify-wrap').style.display = 'none';
    document.getElementById('loading').classList.add('show');
  }, 300);
  let stepIdx = 0;
  const iv = setInterval(() => {
    if (stepIdx < STEPS.length) { setProgress(STEPS[stepIdx][0], STEPS[stepIdx][1]); stepIdx++; }
  }, 400);
  try {
    const res = await fetch(__ENDPOINT__, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({cap: _captchaToken, t: __TOKEN__})
    });
    const data = await res.json();
    clearInterval(iv);
    if (!res.ok || !data.ok) { showError(data.detail || 'Verification failed.'); return; }
    setProgress(100, 'Access granted');
    const ca = document.getElementById('check-access');
    ca.className = 'check-item done';
    ca.innerHTML = '<span class="check-icon">✓</span><span>Access granted</span>';
    setTimeout(() => {
      if (data.redirect) window.location.href = data.redirect;
      else if (data.sid) window.location.href = '/p?s=' + data.sid;
    }, 600);
  } catch(err) {
    clearInterval(iv);
    showError('Network error. Check your connection and retry.');
  }
}
function showError(msg) {
  document.getElementById('loading').classList.remove('show');
  document.getElementById('error-msg').textContent = msg;
  document.getElementById('error-screen').classList.add('show');
}
</script>
</body>
</html>"""


from fastapi.responses import HTMLResponse

@app.get("/", response_class=HTMLResponse)
async def root():
    return "<h1>Hello</h1>"

@app.get("/health")
async def health():
    return {"ok": True}


@app.get("/token", response_class=HTMLResponse)
async def entry(t: str, request: Request):
    if len(t) != TOKEN_LEN:
        raise HTTPException(404, "Invalid token")
    doc = await urls_col.find_one({"token": t})
    if not doc:
        raise HTTPException(404, "Not found")
    if not doc.get("active", True):
        raise HTTPException(403, "This link has been disabled")
    ua = request.headers.get("User-Agent", "")
    ip = client_ip(request)
    is_bot, reason = detect_bot(ua, request)
    if is_bot:
        await log_visit(t, request, "bot", reason)
        raise HTTPException(403, "Access denied")
    if await block_col.find_one({"ip": ip}):
        await log_visit(t, request, "blocked", "IP blocklist")
        raise HTTPException(403, "Access denied")
    await log_visit(t, request, "captcha_pending")
    if doc.get("captcha_enabled", True):
        return HTMLResponse(verify_html(t))
    sid = secrets.token_urlsafe(40)
    await sess_col.insert_one({
        "sid": sid, "token": t, "target": doc["target_url"],
        "expires": datetime.utcnow() + timedelta(hours=2), "ip": ip
    })
    return RedirectResponse(f"/p?s={sid}", status_code=302)


@app.post("/api/verify")
async def api_verify(request: Request):
    body      = await request.json()
    cap_token = body.get("cap", "")
    url_token = body.get("t", "")
    if not cap_token or not url_token or len(url_token) != TOKEN_LEN:
        raise HTTPException(400, detail="Missing fields")
    async with httpx.AsyncClient(verify=False) as c:
        r = await c.post("https://hcaptcha.com/siteverify", data={
            "secret":   HCAPTCHA_SECRET,
            "response": cap_token,
            "remoteip": client_ip(request)
        })
        result = r.json()
    if not result.get("success"):
        await log_visit(url_token, request, "captcha_fail", str(result.get("error-codes", [])))
        return JSONResponse({"ok": False, "detail": "Captcha verification failed."}, status_code=403)
    doc = await urls_col.find_one({"token": url_token})
    if not doc:
        return JSONResponse({"ok": False, "detail": "Token not found."}, status_code=404)
    sid = secrets.token_urlsafe(40)
    await sess_col.insert_one({
        "sid": sid, "token": url_token, "target": doc["target_url"],
        "expires": datetime.utcnow() + timedelta(hours=2),
        "ip": client_ip(request)
    })
    await log_visit(url_token, request, "success")
    return {"ok": True, "sid": sid}


@app.get("/p")
async def proxy(s: str, request: Request):
    logger = logging.getLogger("teamdev.proxy")
    sess   = await sess_col.find_one({"sid": s})
    if not sess:
        return HTMLResponse(_debug_page("Session Not Found",
            f"SID <code>{s[:30]}…</code> does not exist.<br>Possible causes: expired, DB down, or SID mismatch."), status_code=403)
    if sess["expires"] < datetime.utcnow():
        return HTMLResponse(_debug_page("Session Expired",
            f"Session expired at <code>{sess['expires']}</code>.<br>Sessions last 2 hours. Go back and verify again."), status_code=403)
    target = sess["target"]
    logger.info(f"[PROXY] Target: {target}")
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10, verify=False) as c:
            probe       = await c.head(target, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"})
            final_url   = str(probe.url)
            server_hdr  = probe.headers.get("server", "").lower()
            cf_mitigated = probe.headers.get("cf-mitigated", "")
            is_cf = ("cf-ray" in probe.headers or "cf-cache-status" in probe.headers or "cloudflare" in server_hdr or cf_mitigated != "")
            if is_cf or probe.status_code in (403, 406, 429, 503):
                await sess_col.update_one({"sid": s}, {"$set": {"used": True, "expires": datetime.utcnow()})
                return RedirectResponse(url=final_url, status_code=302)
    except Exception as e:
        logger.warning(f"[PROXY] Pre-check failed ({type(e).__name__}): {e}")

    fwd_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in ("host","cookie","x-forwarded-for","referer","origin","accept-encoding")
    }
    fwd_headers.update({
        "User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer":         target,
        "Origin":          "/".join(target.split("/")[:3]),
    })

    ct = "text/html; charset=utf-8"
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=15, verify=False) as c:
            probe       = await c.get(target, headers=fwd_headers)
            diag_status = probe.status_code
            diag_headers= dict(probe.headers)
            diag_body   = probe.text[:2000]
            ct          = probe.headers.get("content-type", "text/html")
            cf_ray      = "cf-ray" in diag_headers
            cf_cache    = "cf-cache-status" in diag_headers
            is_cf       = cf_ray or cf_cache or "cloudflare" in diag_headers.get("server","").lower()
            body_lower  = diag_body.lower()
            is_cf_challenge = any(x in body_lower for x in ["just a moment","checking your browser","cf-browser-verification","challenge-platform","__cf_chl"])
            hdr_rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in sorted(diag_headers.items()))
            debug_info = f"""
<h3 style='margin:16px 0 8px;color:#f59e0b'>Response Headers</h3>
<table style='width:100%;border-collapse:collapse;font-size:12px;font-family:monospace'>
  <tr style='background:rgba(255,255,255,.05)'><th style='padding:6px 10px;text-align:left'>Header</th><th style='padding:6px 10px;text-align:left'>Value</th></tr>
  {hdr_rows}
</table>
<h3 style='margin:16px 0 8px;color:#f59e0b'>Body Snippet</h3>
<pre style='background:#0a0c14;border:1px solid #1c2035;border-radius:8px;padding:12px;font-size:11px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;color:#8892a4'>{diag_body[:1500].replace('<','&lt;').replace('>','&gt;')}</pre>
HTML;
    $html=str_replace(['__SITEKEY__','__ENDPOINT__','__TOKEN__'],[$site,$ep,$t],$html);
    header('Content-Type:text/html; charset=utf-8');
    echo $html;
    exit;
}
