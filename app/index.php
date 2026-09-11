<?php
declare(strict_types=1);

const MAX_TEXT_BYTES = 524288;

function appPrefix(): string
{
    $configured = trim((string) getenv('APP_PREFIX'));
    if ($configured === '' || $configured === '/') {
        return '';
    }
    $prefix = '/' . trim($configured, '/');
    return preg_match('#^/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*$#', $prefix) ? $prefix : '';
}

function cookiePath(): string
{
    $prefix = appPrefix();
    return $prefix === '' ? '/' : $prefix . '/';
}

function sendSecurityHeaders(string $nonce = ''): void
{
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header('Cache-Control: no-store, max-age=0');
    if ($nonce !== '') {
        header("Content-Security-Policy: default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; connect-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    }
}

function jsonResponse(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    sendSecurityHeaders();
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function sessionValid(): bool
{
    $token = $_COOKIE['webclip_session'] ?? '';
    $parts = explode('.', $token, 2);
    if (count($parts) !== 2 || !ctype_digit($parts[0])) {
        return false;
    }
    $expires = (int) $parts[0];
    if ($expires < time()) {
        return false;
    }
    $secret = (string) getenv('CLIPBOARD_SESSION_SECRET');
    if (strlen($secret) < 32) {
        return false;
    }
    $expected = hash_hmac('sha256', 'v1.' . $parts[0], $secret);
    return hash_equals($expected, $parts[1]);
}

function issueSession(): void
{
    $expires = time() + 30 * 24 * 60 * 60;
    $secret = (string) getenv('CLIPBOARD_SESSION_SECRET');
    $signature = hash_hmac('sha256', 'v1.' . $expires, $secret);
    $secure = strtolower($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
    setcookie('webclip_session', $expires . '.' . $signature, [
        'expires' => $expires,
        'path' => cookiePath(),
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
}

function clearSession(): void
{
    setcookie('webclip_session', '', [
        'expires' => 1,
        'path' => cookiePath(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
}

function passwordValid(string $password): bool
{
    $saltHex = (string) getenv('CLIPBOARD_PASSWORD_SALT');
    $expected = strtolower((string) getenv('CLIPBOARD_PASSWORD_DIGEST'));
    $salt = @hex2bin($saltHex);
    if ($salt === false || strlen($expected) !== 64) {
        return false;
    }
    $actual = hash_pbkdf2('sha256', $password, $salt, 200000, 64, false);
    return hash_equals($expected, strtolower($actual));
}

function notePath(): string
{
    return '/data/note.txt';
}

function requireLogin(bool $api = false): void
{
    if (sessionValid()) {
        return;
    }
    if ($api) {
        jsonResponse(['ok' => false, 'error' => 'unauthorized'], 401);
    }
    header('Location: ' . appPrefix() . '/login', true, 303);
    exit;
}

$requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$prefix = appPrefix();
$path = $requestPath;
if ($prefix !== '' && ($requestPath === $prefix || str_starts_with($requestPath, $prefix . '/'))) {
    $path = substr($requestPath, strlen($prefix));
    $path = $path === '' ? '/' : $path;
}
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

if ($path === '/health') {
    header('Content-Type: text/plain; charset=utf-8');
    echo "ok\n";
    exit;
}

if ($path === '/login') {
    if (sessionValid()) {
        header('Location: ' . appPrefix() . '/', true, 303);
        exit;
    }
    $error = false;
    if ($method === 'POST') {
        $password = (string) ($_POST['password'] ?? '');
        if (passwordValid($password)) {
            issueSession();
            header('Location: ' . appPrefix() . '/', true, 303);
            exit;
        }
        usleep(750000);
        $error = true;
    }
    $nonce = bin2hex(random_bytes(16));
    sendSecurityHeaders($nonce);
    header('Content-Type: text/html; charset=utf-8');
    $action = htmlspecialchars(appPrefix() . '/login', ENT_QUOTES, 'UTF-8');
    ?>
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>网页剪贴板 · 登录</title>
  <style nonce="<?= $nonce ?>">
    *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6f8;color:#18212b;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}.card{width:min(92vw,380px);padding:32px;border-radius:18px;background:#fff;box-shadow:0 16px 50px rgba(18,32,51,.12)}h1{margin:0 0 8px;font-size:25px}p{margin:0 0 24px;color:#687383}label{display:block;margin-bottom:8px;font-size:14px;font-weight:650}input{width:100%;height:48px;padding:0 14px;border:1px solid #ced5de;border-radius:10px;font-size:17px;outline:none}input:focus{border-color:#2563eb;box-shadow:0 0 0 3px rgba(37,99,235,.13)}button{width:100%;height:48px;margin-top:16px;border:0;border-radius:10px;background:#2563eb;color:#fff;font-size:16px;font-weight:700;cursor:pointer}.error{margin:0 0 14px;padding:10px 12px;border-radius:9px;background:#fff0f0;color:#b42318;font-size:14px}@media(prefers-color-scheme:dark){body{background:#111827;color:#f3f4f6}.card{background:#1f2937}.card p{color:#9ca3af}input{background:#111827;color:#fff;border-color:#4b5563}}
  </style>
</head>
<body>
  <main class="card">
    <h1>网页剪贴板</h1>
    <p>输入访问密码后使用</p>
    <?php if ($error): ?><div class="error">密码不正确</div><?php endif; ?>
    <form method="post" action="<?= $action ?>">
      <label for="password">访问密码</label>
      <input id="password" name="password" type="password" autocomplete="current-password" autofocus required>
      <button type="submit">进入剪贴板</button>
    </form>
  </main>
</body>
</html>
    <?php
    exit;
}

if ($path === '/logout' && $method === 'POST') {
    clearSession();
    header('Location: ' . appPrefix() . '/login', true, 303);
    exit;
}

if ($path === '/api/note') {
    requireLogin(true);
    if ($method === 'GET') {
        $text = is_file(notePath()) ? (string) file_get_contents(notePath()) : '';
        jsonResponse(['ok' => true, 'text' => $text]);
    }
    if ($method === 'POST') {
        if (($_SERVER['HTTP_X_CLIPBOARD_REQUEST'] ?? '') !== '1') {
            jsonResponse(['ok' => false, 'error' => 'invalid_request'], 403);
        }
        $payload = json_decode((string) file_get_contents('php://input'), true);
        if (!is_array($payload) || !array_key_exists('text', $payload) || !is_string($payload['text'])) {
            jsonResponse(['ok' => false, 'error' => 'invalid_payload'], 400);
        }
        $text = $payload['text'];
        if (strlen($text) > MAX_TEXT_BYTES) {
            jsonResponse(['ok' => false, 'error' => 'too_large'], 413);
        }
        $temporary = '/data/.note-' . bin2hex(random_bytes(8));
        if (file_put_contents($temporary, $text, LOCK_EX) === false || !rename($temporary, notePath())) {
            @unlink($temporary);
            jsonResponse(['ok' => false, 'error' => 'save_failed'], 500);
        }
        jsonResponse(['ok' => true, 'bytes' => strlen($text)]);
    }
    jsonResponse(['ok' => false, 'error' => 'method_not_allowed'], 405);
}

requireLogin();
$nonce = bin2hex(random_bytes(16));
sendSecurityHeaders($nonce);
header('Content-Type: text/html; charset=utf-8');
$logout = htmlspecialchars(appPrefix() . '/logout', ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>网页剪贴板</title>
  <style nonce="<?= $nonce ?>">
    *{box-sizing:border-box}body{margin:0;height:100vh;background:#eef2f6;color:#172033;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}.app{height:100%;display:flex;flex-direction:column;padding:14px;gap:10px}.bar{display:flex;align-items:center;gap:8px;min-height:42px}.title{font-size:18px;font-weight:750;margin-right:auto}.status{font-size:13px;color:#667085}.action{height:36px;padding:0 13px;border:1px solid #cbd3df;border-radius:9px;background:#fff;color:#344054;font-weight:650;cursor:pointer}.action:hover{background:#f8fafc}.danger:hover{color:#b42318;border-color:#f5b7b1}.logout{margin:0}.editor{flex:1;width:100%;resize:none;border:1px solid #d0d7e2;border-radius:13px;padding:18px;background:#fff;color:#172033;box-shadow:0 5px 22px rgba(16,24,40,.06);font:16px/1.65 ui-monospace,SFMono-Regular,Consolas,monospace;outline:none}.editor:focus{border-color:#7ba2ef;box-shadow:0 0 0 3px rgba(37,99,235,.1)}@media(max-width:620px){.app{padding:8px}.bar{flex-wrap:wrap}.title{width:100%;font-size:17px}.status{margin-right:auto}.editor{padding:14px;border-radius:10px}}@media(prefers-color-scheme:dark){body{background:#0f172a;color:#e5e7eb}.status{color:#9ca3af}.action{background:#1f2937;color:#e5e7eb;border-color:#475569}.action:hover{background:#293548}.editor{background:#111827;color:#f3f4f6;border-color:#374151}}
  </style>
</head>
<body>
  <main class="app">
    <div class="bar">
      <div class="title">网页剪贴板</div>
      <div id="status" class="status">正在加载…</div>
      <button id="copy" class="action" type="button">复制全部</button>
      <button id="clear" class="action danger" type="button">清空</button>
      <form class="logout" method="post" action="<?= $logout ?>"><button class="action" type="submit">退出</button></form>
    </div>
    <textarea id="editor" class="editor" maxlength="524288" spellcheck="false" aria-label="剪贴板内容"></textarea>
  </main>
  <script nonce="<?= $nonce ?>">
    const editor=document.getElementById('editor'),statusBox=document.getElementById('status');
    let lastServerText='',dirty=false,saving=false,timer=null;
    const setStatus=(text,bad=false)=>{statusBox.textContent=text;statusBox.style.color=bad?'#b42318':''};
    async function loadNote(show=true){
      try{const response=await fetch('api/note',{cache:'no-store'});if(response.status===401){location.href='login';return}if(!response.ok)throw new Error();const data=await response.json();if(!dirty&&!saving&&data.text!==lastServerText){editor.value=data.text;lastServerText=data.text;if(show)setStatus('已同步')}else if(show)setStatus('已保存')}
      catch{if(show)setStatus('读取失败',true)}
    }
    async function saveNote(){
      if(!dirty||saving)return;saving=true;setStatus('保存中…');const text=editor.value;
      try{const response=await fetch('api/note',{method:'POST',headers:{'Content-Type':'application/json','X-Clipboard-Request':'1'},body:JSON.stringify({text})});if(response.status===401){location.href='login';return}if(!response.ok)throw new Error();lastServerText=text;dirty=editor.value!==text;setStatus('已保存')}
      catch{setStatus('保存失败，将重试',true);dirty=true}finally{saving=false;if(dirty)timer=setTimeout(saveNote,1200)}
    }
    editor.addEventListener('input',()=>{dirty=true;setStatus('未保存');clearTimeout(timer);timer=setTimeout(saveNote,600)});
    document.getElementById('copy').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(editor.value)}catch{editor.select();document.execCommand('copy')}setStatus('已复制')});
    document.getElementById('clear').addEventListener('click',()=>{if(confirm('确定清空剪贴板内容？')){editor.value='';dirty=true;saveNote();editor.focus()}});
    addEventListener('beforeunload',()=>{if(dirty)fetch('api/note',{method:'POST',headers:{'Content-Type':'application/json','X-Clipboard-Request':'1'},body:JSON.stringify({text:editor.value}),keepalive:true})});
    loadNote();setInterval(()=>loadNote(false),3000);
  </script>
</body>
</html>
