<?php
$id = $_GET['id'];
// ruleid: wdr-php-sql-injection
mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
// ruleid: wdr-php-sql-injection
$pdo->query("SELECT * FROM users WHERE name = '" . $_POST['name'] . "'");
// ruleid: wdr-php-sql-injection
DB::select("SELECT * FROM users WHERE name = '" . $request->input('name') . "'");
// ok: wdr-php-sql-injection
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
// ok: wdr-php-sql-injection
$stmt->execute([$id]);
// ok: wdr-php-sql-injection
DB::select('SELECT * FROM users WHERE name = ?', [$request->input('name')]);
// ok: wdr-php-sql-injection
mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . (int) $_GET['id']);
// ok: wdr-php-sql-injection
mysqli_query($conn, "SELECT * FROM users WHERE n = '" . mysqli_real_escape_string($conn, $_GET['n']) . "'");

function sorted($pdo) {
    $sort = $_GET['sort'];
    if (!in_array($sort, ['name', 'age'], true)) {
        return null;
    }
    // ok: wdr-php-sql-injection
    return $pdo->query("SELECT * FROM users ORDER BY $sort");
}

// ruleid: wdr-php-command-injection
system('ping -c 1 ' . $_GET['host']);
// ruleid: wdr-php-command-injection
$out = `ping {$_GET['host']}`;
// ok: wdr-php-command-injection
system('ping -c 1 ' . escapeshellarg($_GET['host']));
// ok: wdr-php-command-injection
$pdo->exec('uptime');

// ruleid: wdr-php-path-traversal
readfile('/data/' . $_GET['file']);
// ruleid: wdr-php-path-traversal
move_uploaded_file($tmp, 'uploads/' . $_FILES['f']['name']);
// ok: wdr-php-path-traversal
readfile('/data/' . basename($_GET['file']));
// ok: wdr-php-path-traversal
file_get_contents('php://input');

function download() {
    $path = realpath('/data/' . $_GET['file']);
    if ($path === false || !str_starts_with($path, '/data/')) {
        exit('no');
    }
    // ok: wdr-php-path-traversal
    readfile($path);
}

// ruleid: wdr-php-file-inclusion
include 'pages/' . $_GET['page'] . '.php';
// ok: wdr-php-file-inclusion
include $pages[$_GET['page']];
// ok: wdr-php-file-inclusion
require_once 'config.php';

// ruleid: wdr-php-ssrf
$ch = curl_init($_GET['url']);
// ruleid: wdr-php-ssrf
curl_setopt($ch, CURLOPT_URL, 'https://' . $_GET['host'] . '/status');
// ok: wdr-php-ssrf
curl_setopt($ch, CURLOPT_URL, 'https://api.example.com/users/' . $_GET['id']);
// ok: wdr-php-ssrf
$ch = curl_init('https://api.example.com/');

// ruleid: wdr-php-xss
echo '<h1>Hello ' . $_GET['name'] . '</h1>';
// ruleid: wdr-php-xss
print("<p>{$_GET['q']}</p>");
// ok: wdr-php-xss
echo '<h1>Hello ' . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . '</h1>';
// ok: wdr-php-xss
echo json_encode(['name' => $_GET['name']]);
// ok: wdr-php-xss
echo (int) $_GET['page'];

// ruleid: wdr-php-open-redirect
header('Location: ' . $_GET['next']);
function next_page($request) {
    // ruleid: wdr-php-open-redirect
    return redirect($request->input('next'));
}
// ok: wdr-php-open-redirect
header('Location: /users/' . $_GET['id']);
// ok: wdr-php-open-redirect
header('X-Request: ' . $_GET['id']);

// ruleid: wdr-php-unsafe-deserialization
unserialize($_COOKIE['cart']);
// ok: wdr-php-unsafe-deserialization
unserialize($_COOKIE['cart'], ['allowed_classes' => false]);
// ok: wdr-php-unsafe-deserialization
json_decode($_COOKIE['cart'], true);

// ruleid: wdr-php-code-injection
eval('$x = ' . $_POST['expr'] . ';');
// ruleid: wdr-php-code-injection
call_user_func($_GET['action']);
// ok: wdr-php-code-injection
call_user_func('strtoupper', $_GET['action']);
?>
<!-- ruleid: wdr-php-xss -->
<p><?= $_GET['msg'] ?></p>
<!-- ok: wdr-php-xss -->
<p><?= htmlspecialchars($_GET['msg']) ?></p>
<?php
class PostController extends Controller {
    public function index(Request $request) {
        // ok: wdr-php-sql-injection
        $q = $request->query($request->query('field'));
        // ruleid: wdr-php-sql-injection
        DB::table('posts')->whereRaw("title = '$q'")->get();
        $post = Post::find($request->query('id'));
        // ok: wdr-php-path-traversal
        readfile($post->path);
    }
}

$cols = explode(',', $_GET['cols']);
// ruleid: wdr-php-sql-injection
mysqli_query($db, "SELECT " . implode(',', $cols) . " FROM t");
if (count($cols) > 9 || array_diff($cols, $columns)) { http_response_code(400); exit; }
// ok: wdr-php-sql-injection
mysqli_query($db, "SELECT " . implode(',', $cols) . " FROM t");
$sort = $_GET['sort'];
if (!is_string($sort) || !in_array($sort, $columns, true)) { exit; }
// ok: wdr-php-sql-injection
mysqli_query($db, "SELECT * FROM t ORDER BY " . $sort);
