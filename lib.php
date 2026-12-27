<?php
declare(strict_types=1);
function app_db(): PDO {
 static $pdo=null; static $statusReady=false;
 if(!$pdo)$pdo=new PDO('mysql:host='.DB_HOST.';dbname='.DB_NAME.';charset=utf8mb4',DB_USER,DB_PASS,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
 if(!$statusReady){
  $q=$pdo->query("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='status'");
  if(!(int)$q->fetchColumn()){$pdo->exec("ALTER TABLE users ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active'");$pdo->exec("UPDATE users SET status='suspended' WHERE is_active=0 AND status='active'");}
  $q=$pdo->query("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='full_name'");
  if(!(int)$q->fetchColumn())$pdo->exec("ALTER TABLE users ADD COLUMN full_name VARCHAR(120) NOT NULL DEFAULT '' AFTER username");
  $pdo->exec("CREATE TABLE IF NOT EXISTS signup_verifications(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NOT NULL,token_hash CHAR(64) NOT NULL UNIQUE,expires_at DATETIME NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_signup_verification_user(user_id),INDEX idx_signup_verification_expiry(expires_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
  $pdo->exec("CREATE TABLE IF NOT EXISTS signup_attempts(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,ip VARCHAR(45) NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_signup_attempt_ip_time(ip,created_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
  foreach(['country'=>'VARCHAR(100) NULL','region'=>'VARCHAR(100) NULL','city'=>'VARCHAR(120) NULL','latitude'=>'DECIMAL(10,7) NULL','longitude'=>'DECIMAL(10,7) NULL'] as $geoCol=>$geoDef){$q=$pdo->prepare("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='visits' AND COLUMN_NAME=?");$q->execute([$geoCol]);if(!(int)$q->fetchColumn())$pdo->exec("ALTER TABLE visits ADD COLUMN ".$geoCol." ".$geoDef);}
  $statusReady=true;
 }
 return $pdo;
}
function json_out($data,int $status=200):never{while(ob_get_level()>0){@ob_end_clean();}http_response_code($status);header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');header('Pragma: no-cache');$json=json_encode($data,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE);if($json===false){http_response_code(500);$json='{"detail":"Could not encode server response."}';}echo $json;exit;}
function request_body():array{$d=json_decode(file_get_contents('php://input'),true);return is_array($d)?$d:[];}
function fail(string $m,int $s=400):never{json_out(['detail'=>$m],$s);}
function esc(string $v):string{return htmlspecialchars($v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function valid_url(string $u):bool{$p=parse_url($u);return is_array($p)&&in_array(strtolower($p['scheme']??''),['http','https'],true)&&!empty($p['host']);}
function request_ip():string{$cf=trim((string)($_SERVER['HTTP_CF_CONNECTING_IP']??''));if($cf!==''&&filter_var($cf,FILTER_VALIDATE_IP))return $cf;return $_SERVER['REMOTE_ADDR']??'0.0.0.0';}
function make_token(int $n=8):string{$c='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';$v='';for($i=0;$i<$n;$i++)$v.=$c[random_int(0,strlen($c)-1)];return $v;}
function make_schema(PDO $p):void{
$sqls=[
"CREATE TABLE IF NOT EXISTS users(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,username VARCHAR(80) NOT NULL UNIQUE,full_name VARCHAR(120) NOT NULL DEFAULT '',email VARCHAR(190) NOT NULL UNIQUE,password_hash VARCHAR(255) NOT NULL,role VARCHAR(20) NOT NULL DEFAULT 'user',is_active TINYINT(1) NOT NULL DEFAULT 1,status VARCHAR(20) NOT NULL DEFAULT 'active',created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,last_login DATETIME NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS urls(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,token VARCHAR(62) NOT NULL UNIQUE,label VARCHAR(190) NOT NULL DEFAULT '',target_url TEXT NOT NULL,captcha_enabled TINYINT(1) NOT NULL DEFAULT 1,active TINYINT(1) NOT NULL DEFAULT 1,clicks BIGINT UNSIGNED NOT NULL DEFAULT 0,visits BIGINT UNSIGNED NOT NULL DEFAULT 0,blocked BIGINT UNSIGNED NOT NULL DEFAULT 0,bots BIGINT UNSIGNED NOT NULL DEFAULT 0,captcha_fails BIGINT UNSIGNED NOT NULL DEFAULT 0,last_visit DATETIME NULL,created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_urls_user_created(user_id,created)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS redirects(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,token VARCHAR(32) NOT NULL UNIQUE,url TEXT NOT NULL,api_key VARCHAR(100) NULL,label VARCHAR(190) NOT NULL DEFAULT '',source VARCHAR(30) NOT NULL DEFAULT 'api',permanent TINYINT(1) NOT NULL DEFAULT 1,expires DATETIME NULL,created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,clicks BIGINT UNSIGNED NOT NULL DEFAULT 0,visits BIGINT UNSIGNED NOT NULL DEFAULT 0,blocked BIGINT UNSIGNED NOT NULL DEFAULT 0,bots BIGINT UNSIGNED NOT NULL DEFAULT 0,captcha_fails BIGINT UNSIGNED NOT NULL DEFAULT 0,last_visit DATETIME NULL,INDEX idx_redirects_user_created(user_id,created),INDEX idx_redirects_expiry(expires)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS visits(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,token VARCHAR(62) NOT NULL,ip VARCHAR(45) NOT NULL,ua TEXT,device VARCHAR(30),browser VARCHAR(30),os VARCHAR(30),referer TEXT,status VARCHAR(30) NOT NULL,reason VARCHAR(255) NOT NULL DEFAULT '',ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_visits_user_ts(user_id,ts),INDEX idx_visits_token_ts(token,ts),INDEX idx_visits_status(status)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS link_sessions(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,sid VARCHAR(100) NOT NULL UNIQUE,token VARCHAR(62) NOT NULL,target TEXT NOT NULL,expires DATETIME NOT NULL,ip VARCHAR(45) NOT NULL,used TINYINT(1) NOT NULL DEFAULT 0,INDEX idx_link_sessions_expiry(expires)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS blocked_ips(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,ip VARCHAR(45) NOT NULL,reason VARCHAR(255) NOT NULL DEFAULT '',ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE KEY uq_block_user_ip(user_id,ip)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS api_keys(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NULL,api_key VARCHAR(100) NOT NULL UNIQUE,label VARCHAR(190) NOT NULL DEFAULT '',active TINYINT(1) NOT NULL DEFAULT 1,usage_count BIGINT UNSIGNED NOT NULL DEFAULT 0,created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,last_used DATETIME NULL,INDEX idx_api_keys_user(user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
"CREATE TABLE IF NOT EXISTS user_settings(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NOT NULL,setting_key VARCHAR(100) NOT NULL,value_json LONGTEXT NOT NULL,UNIQUE KEY uq_user_setting(user_id,setting_key)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
];
foreach($sqls as $sql)$p->exec($sql);
$p->exec("CREATE TABLE IF NOT EXISTS signup_verifications(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NOT NULL,token_hash CHAR(64) NOT NULL UNIQUE,expires_at DATETIME NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_signup_verification_user(user_id),INDEX idx_signup_verification_expiry(expires_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
$p->exec("CREATE TABLE IF NOT EXISTS signup_attempts(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,ip VARCHAR(45) NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_signup_attempt_ip_time(ip,created_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
$q=$p->prepare("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='status'");$q->execute();if(!(int)$q->fetchColumn()){$p->exec("ALTER TABLE users ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active' AFTER role");$p->exec("UPDATE users SET status=IF(is_active=1,'active','suspended')");}
$cols=['users'=>['status'=>"VARCHAR(20) NOT NULL DEFAULT 'active'",'full_name'=>"VARCHAR(120) NOT NULL DEFAULT ''"],'urls'=>['user_id'=>'BIGINT UNSIGNED NULL'],'redirects'=>['user_id'=>'BIGINT UNSIGNED NULL'],'visits'=>['user_id'=>'BIGINT UNSIGNED NULL','country'=>'VARCHAR(100) NULL','region'=>'VARCHAR(100) NULL','city'=>'VARCHAR(120) NULL','latitude'=>'DECIMAL(10,7) NULL','longitude'=>'DECIMAL(10,7) NULL'],'blocked_ips'=>['user_id'=>'BIGINT UNSIGNED NULL'],'api_keys'=>['user_id'=>'BIGINT UNSIGNED NULL'],'link_sessions'=>['user_id'=>'BIGINT UNSIGNED NULL']];
foreach($cols as $table=>$items)foreach($items as $col=>$def){$q=$p->prepare("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");$q->execute([$table,$col]);if(!(int)$q->fetchColumn())$p->exec("ALTER TABLE ".$table." ADD COLUMN ".$col." ".$def);}
 $p->exec("UPDATE users SET status='suspended' WHERE is_active=0 AND status='active'");
 $p->exec("UPDATE users SET is_active=0 WHERE status IN ('suspended','pending','banned')");
 // Older single-admin schemas used a globally unique IP. Make the blocklist user-scoped.
 $idx=$p->query("SHOW INDEX FROM blocked_ips")->fetchAll();$hasComposite=false;$singleIp=[];
 foreach($idx as $row){if($row['Key_name']==='uq_block_user_ip')$hasComposite=true;if((int)$row['Non_unique']===0&&$row['Column_name']==='ip'&&$row['Key_name']!=='PRIMARY')$singleIp[$row['Key_name']]=true;}
 foreach(array_keys($singleIp) as $key)$p->exec("ALTER TABLE blocked_ips DROP INDEX ".$key);
 if(!$hasComposite)$p->exec("ALTER TABLE blocked_ips ADD UNIQUE KEY uq_block_user_ip(user_id,ip)");
}

function ensure_user_status_schema():void{
 static $done=false;if($done)return;$p=app_db();
 $q=$p->query("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='status'");
 if(!(int)$q->fetchColumn()){$p->exec("ALTER TABLE users ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'active' AFTER role");$p->exec("UPDATE users SET status=IF(is_active=1,'active','suspended')");}
 $q=$p->query("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='full_name'");
 if(!(int)$q->fetchColumn())$p->exec("ALTER TABLE users ADD COLUMN full_name VARCHAR(120) NOT NULL DEFAULT '' AFTER username");
 $p->exec("CREATE TABLE IF NOT EXISTS signup_verifications(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NOT NULL,token_hash CHAR(64) NOT NULL UNIQUE,expires_at DATETIME NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_signup_verification_user(user_id),INDEX idx_signup_verification_expiry(expires_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
 $p->exec("CREATE TABLE IF NOT EXISTS signup_attempts(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,ip VARCHAR(45) NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,INDEX idx_signup_attempt_ip_time(ip,created_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
 $done=true;
}
function ensure_redirect_schema():void{static $done=false;if($done)return;$p=app_db();$defs=['original_url'=>'TEXT NULL','short_url'=>'TEXT NULL','link_status'=>"VARCHAR(20) NOT NULL DEFAULT 'active'",'open_type'=>"VARCHAR(20) NOT NULL DEFAULT 'default'"];foreach($defs as $col=>$def){$q=$p->prepare("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='redirects' AND COLUMN_NAME=?");$q->execute([$col]);if(!(int)$q->fetchColumn())$p->exec('ALTER TABLE redirects ADD COLUMN '.$col.' '.$def);} $p->exec("UPDATE redirects SET original_url=url WHERE original_url IS NULL OR original_url=''");$p->exec("UPDATE redirects SET link_status='active' WHERE link_status IS NULL OR link_status=''");$p->exec("UPDATE redirects SET open_type='default' WHERE open_type IS NULL OR open_type=''");$done=true;}
function session_user():?array{if(empty($_SESSION['user_id']))return null;$q=app_db()->prepare('SELECT id,username,email,role,is_active,status FROM users WHERE id=? LIMIT 1');$q->execute([(int)$_SESSION['user_id']]);$u=$q->fetch();if(!$u||!(int)$u['is_active']||(($u['status']??'active')!=='active')){$_SESSION=[];session_regenerate_id(true);return null;}return $u;}
function require_user():array{$u=session_user();if(!$u)fail('Please log in to continue.',401);return $u;}
function require_admin(array $u):void{if(($u['role']??'')!=='admin')fail('Admin permission required.',403);}
function admin_scope(array $u):bool{$all=($_GET['scope']??'')==='all';if($all)require_admin($u);return $all;}
function device_info(string $ua):array{$v=strtolower($ua);$device=preg_match('/iphone|android|mobile|blackberry/',$v)?'Mobile':(preg_match('/ipad|tablet/',$v)?'Tablet':'Desktop');$browser=str_contains($v,'edg')?'Edge':(str_contains($v,'chrome')?'Chrome':(str_contains($v,'firefox')?'Firefox':(str_contains($v,'safari')?'Safari':'Other')));$os=str_contains($v,'windows')?'Windows':(str_contains($v,'android')?'Android':(str_contains($v,'iphone')||str_contains($v,'ipad')?'iOS':(str_contains($v,'linux')?'Linux':'Other')));return ['device'=>$device,'browser'=>$browser,'os'=>$os];}
function visit_geo(string $ip):array{
 $empty=['country'=>null,'region'=>null,'city'=>null,'latitude'=>null,'longitude'=>null];
 if($ip===''||!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE))return $empty;
 if(!function_exists('curl_init'))return $empty;
 $ch=curl_init('https://ipwho.is/'.rawurlencode($ip));
 curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>1,CURLOPT_TIMEOUT=>2,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_HTTPHEADER=>['Accept: application/json']]);
 $raw=curl_exec($ch);$code=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE);curl_close($ch);
 if(!is_string($raw)||$code!==200)return $empty;
 $g=json_decode($raw,true);if(!is_array($g)||empty($g['success']))return $empty;
 $lat=isset($g['latitude'])&&is_numeric($g['latitude'])?(float)$g['latitude']:null;
 $lon=isset($g['longitude'])&&is_numeric($g['longitude'])?(float)$g['longitude']:null;
 if($lat===null||$lon===null||$lat < -90||$lat > 90||$lon < -180||$lon > 180){$lat=null;$lon=null;}
 return ['country'=>!empty($g['country'])?substr((string)$g['country'],0,100):null,'region'=>!empty($g['region'])?substr((string)$g['region'],0,100):null,'city'=>!empty($g['city'])?substr((string)$g['city'],0,120):null,'latitude'=>$lat,'longitude'=>$lon];
}
function record_visit(string $token,string $status,string $reason=''):void{$p=app_db();$q=$p->prepare('SELECT user_id FROM urls WHERE token=? UNION ALL SELECT user_id FROM redirects WHERE token=? LIMIT 1');$q->execute([$token,$token]);$owner=$q->fetchColumn();$ua=$_SERVER['HTTP_USER_AGENT']??'';$d=device_info($ua);$ip=request_ip();$cached=$p->prepare('SELECT country,region,city,latitude,longitude FROM visits WHERE ip=? AND latitude IS NOT NULL ORDER BY ts DESC LIMIT 1');$cached->execute([$ip]);$geo=$cached->fetch()?:visit_geo($ip);$q=$p->prepare('INSERT INTO visits(user_id,token,ip,ua,device,browser,os,referer,status,reason,country,region,city,latitude,longitude,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP())');$q->execute([$owner,$token,$ip,$ua,$d['device'],$d['browser'],$d['os'],$_SERVER['HTTP_REFERER']??'',$status,$reason,$geo['country'],$geo['region'],$geo['city'],$geo['latitude'],$geo['longitude']]);$col=['success'=>'visits','blocked'=>'blocked','bot'=>'bots','captcha_fail'=>'captcha_fails','captcha_pending'=>'clicks'][$status]??null;if($col)foreach(['urls','redirects'] as $tb){$q=$p->prepare("UPDATE ".$tb." SET ".$col."=".$col."+1,last_visit=UTC_TIMESTAMP() WHERE token=?");$q->execute([$token]);}}
function bot_check():array{$ua=$_SERVER['HTTP_USER_AGENT']??'';$v=strtolower($ua);$patterns=['bot','crawl','spider','slurp','googlebot','bingbot','python-requests','curl','wget','scrapy','selenium','puppeteer','playwright','httpx','requests','urllib','semrush','facebookexternalhit','twitterbot','whatsapp','telegram','discordbot','lighthouse','uptimerobot'];if($ua===''||strlen($ua)<20)return [true,'Missing or short User-Agent'];foreach($patterns as $x)if(str_contains($v,$x))return [true,'UA pattern: '.$x];if(!str_starts_with($ua,'Mozilla/')||empty($_SERVER['HTTP_ACCEPT'])||empty($_SERVER['HTTP_ACCEPT_LANGUAGE']))return [true,'Incomplete browser headers'];return [false,''];}
function get_user_setting(int $uid,string $key):?array{$q=app_db()->prepare('SELECT value_json FROM user_settings WHERE user_id=? AND setting_key=?');$q->execute([$uid,$key]);$v=$q->fetchColumn();return $v?json_decode($v,true):null;}
function put_user_setting(int $uid,string $key,array $v):void{$q=app_db()->prepare('INSERT INTO user_settings(user_id,setting_key,value_json) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value_json=VALUES(value_json)');$q->execute([$uid,$key,json_encode($v)]);}
function apply_shortener(string $url,int $uid,string $channel='dashboard',?string &$warning=null):string{$warning=null;$feature=$channel==='api'?'api_shortener':'dashboard_shortener';if(!user_feature_enabled($uid,$feature))return $url;$c=(array)(get_user_setting($uid,'shortener')??[]);$legacy=array_key_exists('enabled',$c)?(bool)$c['enabled']:true;$k=$channel==='api'?'api_enabled':'dashboard_enabled';$enabled=array_key_exists($k,$c)?(bool)$c[$k]:$legacy;if(!$enabled)return $url;$endpoint=trim((string)($c['shortener_url']??''));$key=trim((string)($c['shortener_api_key']??''));if($endpoint===''||$key===''){$warning='Shortener details not found.';return $url;}try{$ch=curl_init(rtrim($endpoint,'/').'?'.http_build_query(['api'=>$key,'url'=>$url,'format'=>'json']));if(!$ch){$warning='Shortener returns error.';return $url;}curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>10,CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_FOLLOWLOCATION=>true,CURLOPT_MAXREDIRS=>3]);$r=curl_exec($ch);$code=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE);$err=curl_error($ch);curl_close($ch);if($r===false||$code>=400){$warning='Shortener returns error.'.($err!==''?' '.$err:'');return $url;}$d=json_decode((string)$r,true);$short='';if(is_array($d)){$short=(string)($d['shortenedUrl']??$d['short_url']??$d['shorturl']??$d['shortUrl']??$d['url']??($d['data']['shortenedUrl']??''));if(($d['status']??'success')!=='success')$short='';}else{$plain=trim((string)$r);if(filter_var($plain,FILTER_VALIDATE_URL))$short=$plain;}if($short===''||!filter_var($short,FILTER_VALIDATE_URL)){$warning='Shortener returns error.';return $url;}return $short;}catch(Throwable $e){$warning='Shortener returns error.';return $url;}}
function global_brand_config():array{$q=app_db()->query("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1");$adminId=(int)$q->fetchColumn();$saved=$adminId?get_user_setting($adminId,'platform_branding'):null;$name=trim((string)($saved['name']??''));$description=trim((string)($saved['description']??''));return ['name'=>$name!==''?$name:'Anti Bypass','description'=>$description!==''?$description:'Smart Link Protection Made Simple.'];}
function global_auth_security_config():array{
 $q=app_db()->query("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1");$adminId=(int)$q->fetchColumn();
 $saved=(array)($adminId?get_user_setting($adminId,'global_auth_security'):[]);
 $mode=(string)($saved['signup_verification_mode']??'manual');
 if(!in_array($mode,['email','manual','none'],true))$mode='manual';
 return ['login_captcha_enabled'=>!empty($saved['login_captcha_enabled']),'signup_captcha_enabled'=>!empty($saved['signup_captcha_enabled']),'signup_page_enabled'=>(array_key_exists('signup_page_enabled',$saved)?(bool)$saved['signup_page_enabled']:true),'signup_verification_mode'=>$mode];
}
function global_feature_controls():array{$id=global_admin_id();$v=(array)($id?get_user_setting($id,'global_feature_controls'):[]);$legacy=(array)($id?get_user_setting($id,'global_location_analytics'):[]);$locDefault=array_key_exists('enabled',$legacy)?(bool)$legacy['enabled']:true;return ['dashboard_shortener'=>array_key_exists('dashboard_shortener',$v)?(bool)$v['dashboard_shortener']:true,'api_shortener'=>array_key_exists('api_shortener',$v)?(bool)$v['api_shortener']:true,'api_bot_detection'=>array_key_exists('api_bot_detection',$v)?(bool)$v['api_bot_detection']:true,'location_analytics'=>array_key_exists('location_analytics',$v)?(bool)$v['location_analytics']:$locDefault];}
function user_feature_overrides(int $uid):array{return (array)(get_user_setting($uid,'feature_overrides')??[]);}
function user_feature_enabled(int $uid,string $feature):bool{$allowed=['dashboard_shortener','api_shortener','location_analytics'];if(!in_array($feature,$allowed,true))return false;$q=app_db()->prepare('SELECT role FROM users WHERE id=?');$q->execute([$uid]);if($q->fetchColumn()==='admin')return true;$o=user_feature_overrides($uid);$v=(string)($o[$feature]??'inherit');if($v==='enabled')return true;if($v==='disabled')return false;$g=global_feature_controls();return (bool)$g[$feature];}
function global_user_location_analytics_enabled(int $uid=0):bool{return $uid>0?user_feature_enabled($uid,'location_analytics'):global_feature_controls()['location_analytics'];}
function global_admin_id():int{$q=app_db()->query("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1");return (int)$q->fetchColumn();}
function smtp_secret_key():string{return hash('sha256',(defined('DB_PASS')?DB_PASS:'').':'.(defined('DB_NAME')?DB_NAME:'anti-bypass'),true);}
function smtp_encrypt(string $v):string{if($v==='')return '';if(!function_exists('openssl_encrypt'))throw new RuntimeException('OpenSSL is required.');$iv=random_bytes(12);$tag='';$ct=openssl_encrypt($v,'aes-256-gcm',smtp_secret_key(),OPENSSL_RAW_DATA,$iv,$tag);if($ct===false)throw new RuntimeException('Could not encrypt SMTP password.');return base64_encode($iv.$tag.$ct);}
function smtp_decrypt(string $v):string{if($v==='')return '';$raw=base64_decode($v,true);if($raw===false||strlen($raw)<28)return '';$out=openssl_decrypt(substr($raw,28),'aes-256-gcm',smtp_secret_key(),OPENSSL_RAW_DATA,substr($raw,0,12),substr($raw,12,16));return $out===false?'':$out;}
function global_smtp_config():array{$id=global_admin_id();$v=(array)($id?get_user_setting($id,'global_smtp'):[]);return ['host'=>(string)($v['host']??''),'port'=>(int)($v['port']??587),'username'=>(string)($v['username']??''),'password'=>smtp_decrypt((string)($v['password_enc']??'')),'encryption'=>(string)($v['encryption']??'tls'),'from_email'=>(string)($v['from_email']??''),'from_name'=>(string)($v['from_name']??'Anti Bypass'),'configured'=>!empty($v['host'])&&!empty($v['from_email'])];}
function global_contact_config():array{$id=global_admin_id();$v=(array)($id?get_user_setting($id,'global_contact'):[]);return ['email'=>(string)($v['email']??''),'telegram'=>(string)($v['telegram']??''),'whatsapp'=>(string)($v['whatsapp']??'')];}
function smtp_send(string $to,string $subject,string $html):bool{$c=global_smtp_config();if(!$c['configured']||$c['username']===''||$c['password']==='')return false;$remote=($c['encryption']==='ssl'?'ssl://':'tcp://').$c['host'].':'.$c['port'];$fp=@stream_socket_client($remote,$errno,$errstr,15,STREAM_CLIENT_CONNECT);if(!$fp)return false;stream_set_timeout($fp,15);$read=function()use($fp){$r='';while(($line=fgets($fp,515))!==false){$r.=$line;if(strlen($line)<4||$line[3]===' ')break;}return $r;};$send=function($cmd,$codes)use($fp,$read){fwrite($fp,$cmd."\r\n");$r=$read();if(!in_array((int)substr($r,0,3),$codes,true))throw new RuntimeException(trim($r));};try{$g=$read();if((int)substr($g,0,3)!==220)throw new RuntimeException('SMTP greeting failed');$ehlo='EHLO '.($_SERVER['HTTP_HOST']??'localhost');$send($ehlo,[250]);if($c['encryption']==='tls'){$send('STARTTLS',[220]);if(!stream_socket_enable_crypto($fp,true,STREAM_CRYPTO_METHOD_TLS_CLIENT))throw new RuntimeException('TLS failed');$send($ehlo,[250]);}$send('AUTH LOGIN',[334]);$send(base64_encode($c['username']),[334]);$send(base64_encode($c['password']),[235]);$send('MAIL FROM:<'.$c['from_email'].'>',[250]);$send('RCPT TO:<'.$to.'>',[250,251]);$send('DATA',[354]);$from=preg_replace('/[\r\n]/','',$c['from_name']);$subject=preg_replace('/[\r\n]/',' ',$subject);$headers='From: '.$from.' <'.$c['from_email'].">\r\nTo: ".$to."\r\nSubject: ".$subject."\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n";$html=preg_replace('/(?m)^\./','..',$html);fwrite($fp,$headers.$html."\r\n.\r\n");$r=$read();if((int)substr($r,0,3)!==250)throw new RuntimeException('SMTP send failed');$send('QUIT',[221]);fclose($fp);return true;}catch(Throwable $e){error_log('SMTP error: '.$e->getMessage());fclose($fp);return false;}}
function global_hcaptcha_config():array{$q=app_db()->query("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1");$adminId=(int)$q->fetchColumn();$saved=$adminId?get_user_setting($adminId,'global_hcaptcha'):null;return ['sitekey'=>(string)($saved['sitekey']??(defined('HCAPTCHA_SITEKEY')?HCAPTCHA_SITEKEY:'')),'secret'=>(string)($saved['secret']??(defined('HCAPTCHA_SECRET')?HCAPTCHA_SECRET:''))];}
function captcha_valid(string $v):bool{$cfg=global_hcaptcha_config();if($cfg['secret']==='')return false;$ch=curl_init('https://api.hcaptcha.com/siteverify');curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>http_build_query(['secret'=>$cfg['secret'],'response'=>$v,'remoteip'=>request_ip()]),CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>12]);$r=curl_exec($ch);$d=json_decode((string)$r,true);return is_array($d)&&!empty($d['success']);}

function token_theme_head():string{return <<<'HTML'
<script>
(function(){var t='light';try{var saved=localStorage.getItem('nk-token-theme');if(saved==='light'||saved==='dark')t=saved;}catch(e){}document.documentElement.dataset.theme=t;})();
</script>
<style>
:root[data-theme="light"]{color-scheme:light;--bg:#f4f7fc;--card:#fff;--border:#dbe3ef;--border2:#cbd6e5;--cyan:#007d9e;--violet:#7050d8;--green:#087e61;--red:#c92e50;--text:#15223a;--muted:#596b85;}
:root[data-theme="dark"]{color-scheme:dark}
.theme-switch{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--border2);background:var(--card);color:var(--muted);border-radius:999px;padding:7px 11px;font:10px var(--mono);cursor:pointer;transition:color .2s,border-color .2s;white-space:nowrap;}
.theme-switch:hover,.theme-switch:focus-visible{color:var(--cyan);border-color:var(--cyan);}
.theme-switch svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;}
.theme-switch .sun{display:none}.theme-switch .moon{display:block}
:root[data-theme="light"] .theme-switch .sun{display:block}:root[data-theme="light"] .theme-switch .moon{display:none}
:root[data-theme="light"] body:before{opacity:.65}
:root[data-theme="light"] .card{box-shadow:0 20px 55px #304a7520,inset 0 1px #fff}
:root[data-theme="light"] .brand-name,:root[data-theme="light"] h1{background:none;-webkit-text-fill-color:var(--text);color:var(--text)}
:root[data-theme="light"] .brand-name:hover{color:var(--cyan);-webkit-text-fill-color:var(--cyan)}
:root[data-theme="light"] .check-item,:root[data-theme="light"] .step{background:#f7f9fd}
:root[data-theme="light"] .check-item.active,:root[data-theme="light"] .step.active{background:#eaf8fc;border-color:#8acbdb}
:root[data-theme="light"] .check-item.done,:root[data-theme="light"] .step.done{background:#eaf8f3;border-color:#a1d8c8}
:root[data-theme="light"] .warning-bar{background:#fff1f4;border-color:#f1c2ce}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
</style>
HTML;
}
function token_theme_control():string{return <<<'HTML'
<button class="theme-switch" id="theme-switch" type="button" aria-label="Switch color theme" title="Switch color theme"><svg class="moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.9 13.35A9 9 0 0 1 10.65 3.1 9 9 0 1 0 20.9 13.35Z"/></svg><svg class="sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/></svg><span id="theme-label">Light</span></button>
HTML;
}
function token_theme_script():string{return <<<'HTML'
<script>
(function(){
 const root=document.documentElement, button=document.getElementById('theme-switch'), label=document.getElementById('theme-label');
 if(!button)return;
 function sync(){const light=root.dataset.theme==='light';label.textContent=light?'Dark':'Light';button.setAttribute('aria-label',light?'Switch to dark theme':'Switch to light theme');const meta=document.querySelector('meta[name="theme-color"]');if(meta)meta.content=light?'#f4f7fc':'#060810';}
 sync();
 button.addEventListener('click',function(){const next=root.dataset.theme==='light'?'dark':'light';root.dataset.theme=next;try{localStorage.setItem('nk-token-theme',next);}catch(e){}sync();if(typeof window.updateCaptchaTheme==='function')window.updateCaptchaTheme(next);});
})();
</script>
HTML;
}

function render_redirecting_page(string $target,?int $ownerId=null):never{
    $brand=esc(global_brand_config()['name']);$safeTarget=esc($target);$themeHead=token_theme_head();$themeControl=token_theme_control();$themeScript=token_theme_script();
    $premium=(array)($ownerId ? (get_user_setting($ownerId,'link_open_settings')??[]) : []);
    $premiumUrl=trim((string)($premium['premium_url']??''));
    $premiumHref=!empty($premium['premium_enabled'])&&valid_url($premiumUrl)?esc($premiumUrl):'';
    $premiumBlock=$premiumHref!==''?'<aside class="premium-offer"><div class="premium-label">✦ Premium</div><p>Buy Premium to skip these ad pages</p><a class="premium-btn" href="'.$premiumHref.'" rel="noopener noreferrer">Get Premium</a></aside>':'';
    $targetJson=json_encode($target,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT);
    header('Content-Type:text/html; charset=utf-8');
    echo '<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#060810"><meta http-equiv="refresh" content="18;url='.$safeTarget.'"><title>Redirecting · '.$brand.'</title>'.$themeHead.'<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet"><style>*{box-sizing:border-box;margin:0;padding:0}:root{--bg:#060810;--card:#0b0d18;--border:#181d2e;--border2:#222840;--cyan:#00d4ff;--violet:#8b5cf6;--green:#00e5a0;--text:#dde4f0;--muted:#65708b;--mono:"Space Mono",monospace;--sans:"DM Sans",sans-serif}html,body{min-height:100%;background:var(--bg)}body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;color:var(--text);font-family:var(--sans);position:relative;overflow-x:hidden}body:before{content:"";position:fixed;inset:0;background:radial-gradient(ellipse 80% 60% at 20% 10%,rgba(139,92,246,.09),transparent 60%),radial-gradient(ellipse 60% 50% at 80% 90%,rgba(0,212,255,.07),transparent 60%);pointer-events:none}.wrap{position:relative;width:100%;max-width:400px;animation:enter .55s cubic-bezier(.16,1,.3,1) both}@keyframes enter{from{opacity:0;transform:translateY(22px)}to{opacity:1;transform:none}}.brand{display:flex;align-items:center;justify-content:center;gap:8px;margin-bottom:20px;flex-wrap:wrap}.brand-name{text-decoration:none}.brand-name:focus-visible{outline:2px solid var(--cyan);outline-offset:4px;border-radius:4px}.brand .theme-switch{margin-left:auto}.logo{width:34px;height:34px;display:grid;place-items:center;border:1px solid rgba(0,212,255,.25);border-radius:12px;background:rgba(0,212,255,.08);color:var(--cyan);font-size:21px}.brand-name{font-size:17px;font-weight:800;background:linear-gradient(135deg,#fff 30%,var(--cyan));-webkit-background-clip:text;-webkit-text-fill-color:transparent}.card{padding:28px 24px;border:1px solid var(--border);border-radius:20px;background:var(--card);box-shadow:0 28px 64px #0009,inset 0 1px #ffffff08;text-align:center}.pill{display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border:1px solid #00d4ff2b;border-radius:100px;background:#00d4ff0d;color:var(--cyan);font:9px var(--mono);letter-spacing:.12em;text-transform:uppercase;margin-bottom:16px}.dot{width:5px;height:5px;border-radius:50%;background:var(--cyan);animation:pulse 1.4s infinite}@keyframes pulse{50%{opacity:.2}}h1{font-size:22px;font-weight:800;margin-bottom:9px;background:linear-gradient(135deg,#fff 25%,var(--cyan));-webkit-background-clip:text;-webkit-text-fill-color:transparent}.sub{font:11px/1.75 var(--mono);color:var(--muted);margin-bottom:23px}.steps{display:grid;gap:8px;margin-bottom:22px;text-align:left}.step{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:#ffffff04;color:var(--muted);font:10px var(--mono)}.step.done{border-color:#00e5a04d;background:#00e5a00a;color:var(--green)}.step.active{border-color:#00d4ff55;background:#00d4ff0a;color:var(--cyan)}.symbol{width:17px;text-align:center;font-size:14px}.progress{height:3px;border-radius:4px;background:var(--border2);overflow:hidden;margin:18px 0 12px}.bar{height:100%;width:0;background:linear-gradient(90deg,var(--cyan),var(--violet));animation:fill 1.8s ease forwards}@keyframes fill{to{width:100%}}.hint{font:9px/1.6 var(--mono);color:var(--muted)}.timer{font:700 34px var(--mono);color:var(--cyan);margin:16px 0 8px}.premium-offer{margin-top:18px;padding:17px;border-radius:15px;border:1px solid #9a7bff;background:linear-gradient(135deg,#8b5cf62b,#00d4ff0b);text-align:left}.premium-label{display:inline-block;padding:4px 8px;border-radius:6px;background:#8b5cf62b;color:#bca7ff;font:700 9px var(--mono);margin-bottom:10px}.premium-offer p{font:750 15px var(--sans);margin-bottom:12px}.premium-btn{display:inline-block;padding:9px 15px;border-radius:9px;background:linear-gradient(135deg,var(--violet),#00a9d4);color:white;text-decoration:none;font:700 11px var(--sans)}@media(max-width:480px){.card{padding:23px 17px}h1{font-size:20px}}</style></head><body><main class="wrap"><div class="brand"><div class="logo">↗</div><a class="brand-name" href="/">'.$brand.'</a>'.$themeControl.'</div><section class="card"><div class="pill"><span class="dot"></span>Secure Redirect</div><h1>Redirecting you</h1><p class="sub">Your destination is ready. Please wait while we securely take you to the requested page.</p><div class="timer" id="redirect-countdown">18</div><p class="hint">Redirecting automatically in seconds</p>'.$premiumBlock</section></main><script>const destination='.$targetJson.';let remaining=18;const timer=document.getElementById("redirect-countdown");const countdown=window.setInterval(()=>{remaining--;timer.textContent=String(remaining);if(remaining<=0){window.clearInterval(countdown);window.location.replace(destination);}},1000);</script>'.$themeScript.'</body></html>';
    exit;
}
function render_verify(string $token,string $endpoint,?int $ownerId=null):never{
    $premium=(array)($ownerId ? (get_user_setting($ownerId,'link_open_settings')??[]) : []);
    $premiumUrl=trim((string)($premium['premium_url']??''));
    $premiumHref=!empty($premium['premium_enabled'])&&valid_url($premiumUrl)?esc($premiumUrl):'';
    $cfg=global_hcaptcha_config();
    $site=esc($cfg['sitekey']);
    $t=json_encode($token,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);
    $ep=json_encode($endpoint,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);
    $premiumBlock=$premiumHref!==''?'<aside class="premium-offer"><div class="premium-label">✦ Premium</div><p>Buy Premium to skip these ad pages</p><a class="premium-btn" href="'.$premiumHref.'" rel="noopener noreferrer">Get Premium</a></aside>':'';
    $html= <<<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0,viewport-fit=cover"/>
<meta name="theme-color" content="#060810"/>
<title>Verify — TeamDev</title>
__THEME_HEAD__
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
  padding:20px;padding-top:max(20px,env(safe-area-inset-top));padding-bottom:max(20px,env(safe-area-inset-bottom));position:relative;overflow-x:hidden;}
body::before{content:'';position:fixed;inset:0;
  background:radial-gradient(ellipse 80% 60% at 20% 10%,rgba(139,92,246,.09) 0%,transparent 60%),
    radial-gradient(ellipse 60% 50% at 80% 90%,rgba(0,212,255,.07) 0%,transparent 60%);
  pointer-events:none;z-index:0;}
body::after{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(0,212,255,.018) 1px,transparent 1px),linear-gradient(90deg,rgba(0,212,255,.018) 1px,transparent 1px);
  background-size:52px 52px;pointer-events:none;z-index:0;}
.glow-orb{position:fixed;bottom:-20%;right:-10%;width:55%;height:55%;
  background:radial-gradient(ellipse,rgba(0,212,255,.06) 0%,transparent 65%);pointer-events:none;z-index:0;}
.wrap{position:relative;z-index:1;width:100%;max-width:400px;margin:auto;animation:slideIn .6s cubic-bezier(.16,1,.3,1) both;}
@keyframes slideIn{from{opacity:0;transform:translateY(28px)}to{opacity:1;transform:none}}
.brand{display:flex;align-items:center;justify-content:center;gap:8px;margin-bottom:20px;flex-wrap:wrap;}.brand .theme-switch{margin-left:auto;}.brand-name{text-decoration:none;}.brand-name:focus-visible{outline:2px solid var(--cyan);outline-offset:4px;border-radius:4px;}
.brand-logo{width:34px;height:34px;background:linear-gradient(135deg,rgba(0,212,255,.15),rgba(139,92,246,.15));
  border:1px solid rgba(0,212,255,.25);border-radius:12px;display:flex;align-items:center;justify-content:center;
  animation:logoPulse 3s ease-in-out infinite;}
@keyframes logoPulse{0%,100%{box-shadow:0 0 0 0 rgba(0,212,255,.2)}50%{box-shadow:0 0 0 8px rgba(0,212,255,.0)}}
.brand-name{font-size:17px;font-weight:800;letter-spacing:-.3px;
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
.checks{display:flex;flex-direction:column;gap:7px;margin:0 0 22px;}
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
.premium-offer{position:relative;isolation:isolate;overflow:hidden;margin-top:18px;padding:17px;border-radius:15px;border:1px solid #9a7bff;background:linear-gradient(135deg,#8b5cf62b,#00d4ff0b);box-shadow:0 8px 24px #7650db24;}
.premium-offer::after{content:'';position:absolute;z-index:-1;width:150px;height:150px;right:-60px;top:-80px;background:radial-gradient(circle,#9b7bff38,transparent 70%);pointer-events:none;}
.premium-label{display:inline-flex;align-items:center;gap:6px;padding:4px 8px;border-radius:6px;background:#8b5cf62b;color:#bca7ff;font-family:var(--mono);font-size:9px;font-weight:700;letter-spacing:.10em;text-transform:uppercase;margin-bottom:10px;}
.premium-offer p{font-size:15px;font-weight:750;color:var(--text);line-height:1.45;margin:0 0 14px;}
.premium-btn{display:flex;align-items:center;justify-content:center;gap:8px;text-align:center;text-decoration:none;padding:12px;border-radius:10px;background:linear-gradient(135deg,#7754e8,#5b49d7);color:#fff;font-size:13px;font-weight:750;box-shadow:0 5px 16px #6949d750;transition:transform .2s,filter .2s;}
.premium-btn:hover{filter:brightness(1.12);transform:translateY(-1px);}
.premium-btn:focus-visible{outline:2px solid var(--cyan);outline-offset:3px;}
:root[data-theme="light"] .premium-offer{border-color:#9a80ef;background:linear-gradient(135deg,#f0eaff,#f5faff);box-shadow:0 8px 22px #6b4bce22;}
:root[data-theme="light"] .premium-label{color:#6940c5;background:#e6dcff;}
@media(max-width:480px){.card{padding:22px 16px;}h1{font-size:20px;}.brand{margin-bottom:18px;}}
@media(max-width:350px){.brand{gap:6px}.brand .theme-switch{margin-left:4px}.brand-name{font-size:15px}.captcha-wrap{max-width:100%;overflow-x:auto;}}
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
    <a class="brand-name" href="/">TeamDev</a>
    __THEME_CONTROL__
  </div>
  <div class="card">
    <div class="status-pill"><span class="pill-dot"></span>Verify Access</div>
    <div class="checks">
      __PREMIUM_BLOCK__
      <div class="check-item active" id="check-captcha"><span class="check-icon" aria-hidden="true">◇</span><span>Verify Captcha to Continue</span></div>
    </div>
    <div class="captcha-wrap">
      <div id="token-captcha" data-sitekey="__SITEKEY__"></div>
    </div>
    <button id="verify-btn" disabled onclick="doVerify()">Continue</button>
    <div class="warning-bar"><span>⚠</span><span>Automated access is strictly blocked.</span></div>
  </div>
</div>
<script>
let tokenCaptchaId = null;
let tokenCaptchaReady = false;
function renderTokenCaptcha(){
  if(!tokenCaptchaReady || typeof hcaptcha==='undefined')return;
  const el=document.getElementById('token-captcha');
  tokenCaptchaId=hcaptcha.render(el,{sitekey:el.dataset.sitekey,theme:document.documentElement.dataset.theme==='light'?'light':'dark',callback:onCaptchaSolved,'expired-callback':onCaptchaExpired});
}
window.tokenCaptchaOnload=function(){tokenCaptchaReady=true;renderTokenCaptcha();};
window.updateCaptchaTheme=function(theme){
  if(!tokenCaptchaReady || typeof hcaptcha==='undefined')return;
  if(tokenCaptchaId!==null && typeof hcaptcha.setTheme==='function'){hcaptcha.setTheme(tokenCaptchaId,theme);return;}
  if(tokenCaptchaId!==null){
    if(typeof hcaptcha.remove==='function')hcaptcha.remove(tokenCaptchaId);
    else hcaptcha.reset(tokenCaptchaId);
    tokenCaptchaId=null;
    const old=document.getElementById('token-captcha');
    const fresh=document.createElement('div');fresh.id='token-captcha';fresh.dataset.sitekey=old.dataset.sitekey;old.replaceWith(fresh);
    onCaptchaExpired();
  }
  renderTokenCaptcha();
};
function onCaptchaExpired(){
  _captchaToken=null;
  document.getElementById('verify-btn').disabled=true;
  const c=document.getElementById('check-captcha');c.className='check-item active';c.innerHTML='<span class="check-icon" aria-hidden="true">◇</span><span>Verify Captcha to Continue</span>';
}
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
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {'Content-Type': 'application/json', 'Accept': 'application/json'},
      body: JSON.stringify({cap: _captchaToken, t: __TOKEN__})
    });
    const responseText = await res.text();
    let data;
    try {
      data = JSON.parse(responseText);
    } catch (_) {
      const preview = responseText.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 180);
      clearInterval(iv);
      showError('Server returned an invalid response (HTTP ' + res.status + '). ' + (preview || 'Check hosting PHP error log and rewrite rules.'));
      return;
    }
    clearInterval(iv);
    if (!res.ok || !data.ok) { showError(data.detail || ('Verification request failed (HTTP ' + res.status + ').')); return; }
    setProgress(100, 'Access granted');
    setTimeout(() => {
      if (data.redirect) window.location.href = data.redirect;
      else if (data.sid) window.location.href = '/p?s=' + data.sid;
    }, 600);
  } catch(err) {
    clearInterval(iv);
    showError('Could not complete the verification request: ' + (err && err.message ? err.message : 'Network or server response error') + '. Check the hosting error log and browser network request.');
  }
}
function showError(msg) {
  document.getElementById('loading').classList.remove('show');
  document.getElementById('error-msg').textContent = msg;
  document.getElementById('error-screen').classList.add('show');
}
</script>
__THEME_SCRIPT__
<script src="https://js.hcaptcha.com/1/api.js?render=explicit&amp;onload=tokenCaptchaOnload" async defer></script>
</body>
</html>
HTML;
    $brand=esc(global_brand_config()['name']);
    $html=str_replace(['__PREMIUM_BLOCK__','__SITEKEY__','__ENDPOINT__','__TOKEN__','__THEME_HEAD__','__THEME_CONTROL__','__THEME_SCRIPT__','TeamDev'],[$premiumBlock,$site,$ep,$t,token_theme_head(),token_theme_control(),token_theme_script(),$brand],$html);
    header('Content-Type:text/html; charset=utf-8');
    echo $html;
    exit;
}
