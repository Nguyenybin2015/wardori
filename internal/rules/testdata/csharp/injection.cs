using Microsoft.AspNetCore.Mvc;

public class UsersController : Controller
{
    private readonly HttpClient _client;

    [HttpGet("users")]
    public async Task<IActionResult> List(string name, int page, string sort)
    {
        // ruleid: wdr-cs-sql-injection
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);
        // ruleid: wdr-cs-sql-injection
        var rows = db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'");
        // ok: wdr-cs-sql-injection
        var paged = db.Users.FromSqlRaw($"SELECT * FROM Users ORDER BY Id OFFSET {page} ROWS");
        // ok: wdr-cs-sql-injection
        var safe = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn);
        // ok: wdr-cs-sql-injection
        safe.Parameters.AddWithValue("@name", name);
        // ok: wdr-cs-sql-injection
        var ef = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}");
        if (!Columns.Contains(sort))
        {
            return BadRequest();
        }
        // ok: wdr-cs-sql-injection
        var ordered = db.Users.FromSqlRaw("SELECT * FROM Users ORDER BY " + sort);
        return Ok(rows);
    }

    [HttpPost("ping")]
    public IActionResult Ping(string host)
    {
        // ruleid: wdr-cs-command-injection
        Process.Start("cmd.exe", "/c ping " + host);
        // ok: wdr-cs-command-injection
        Process.Start("uptime");
        var info = new ProcessStartInfo("ping");
        // ok: wdr-cs-command-injection
        info.ArgumentList.Add(host);
        return Ok();
    }

    [HttpGet("file")]
    public IActionResult Download(string file)
    {
        // ruleid: wdr-cs-path-traversal
        var a = System.IO.File.ReadAllBytes(Path.Combine(Root, file));
        // ok: wdr-cs-path-traversal
        var b = System.IO.File.ReadAllBytes(Path.Combine(Root, Path.GetFileName(file)));
        var full = Path.GetFullPath(Path.Combine(Root, file));
        if (!full.StartsWith(Root))
        {
            return Forbid();
        }
        // ok: wdr-cs-path-traversal
        return PhysicalFile(full, "application/octet-stream");
    }

    [HttpGet("fetch")]
    public async Task<IActionResult> Fetch(string url, string id)
    {
        // ruleid: wdr-cs-ssrf
        await _client.GetAsync(url);
        // ruleid: wdr-cs-ssrf
        await _client.GetStringAsync(Request.Query["url"]);
        // ok: wdr-cs-ssrf
        await _client.GetAsync($"https://api.example.com/users/{id}");
        // ok: wdr-cs-ssrf
        await _client.GetAsync("https://api.example.com/users/" + id);
        return Ok();
    }

    [HttpGet("hello")]
    public IActionResult Hello(string name)
    {
        // ruleid: wdr-cs-xss-response
        var bad = Content("<h1>Hello " + name + "</h1>", "text/html");
        // ok: wdr-cs-xss-response
        var plain = Content("Hello " + name, "text/plain");
        // ok: wdr-cs-xss-response
        return Content("<h1>Hello " + HtmlEncoder.Default.Encode(name) + "</h1>", "text/html");
    }

    [HttpGet("login")]
    public IActionResult Login(string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl))
        {
            // ok: wdr-cs-open-redirect
            return Redirect(returnUrl);
        }
        // ok: wdr-cs-open-redirect
        var local = LocalRedirect(returnUrl);
        // ok: wdr-cs-open-redirect
        var user = Redirect("/users/" + returnUrl);
        // ruleid: wdr-cs-open-redirect
        return Redirect(returnUrl);
    }

    [HttpPost("eval")]
    public async Task<IActionResult> Eval([FromBody] ScriptRequest body)
    {
        // ruleid: wdr-cs-code-injection
        await CSharpScript.EvaluateAsync(body.Code);
        // ok: wdr-cs-code-injection
        await CSharpScript.EvaluateAsync("1 + 1");
        return Ok();
    }
}

public static class Extractor
{
    public static void Unsafe(ZipArchive archive, string dest)
    {
        foreach (var entry in archive.Entries)
        {
            // ruleid: wdr-cs-zip-slip
            entry.ExtractToFile(Path.Combine(dest, entry.FullName));
        }
    }

    public static void Safe(ZipArchive archive, string dest)
    {
        foreach (var entry in archive.Entries)
        {
            var target = Path.GetFullPath(Path.Combine(dest, entry.FullName));
            if (!target.StartsWith(dest))
            {
                throw new IOException("bad entry");
            }
            // ok: wdr-cs-zip-slip
            entry.ExtractToFile(target);
        }
    }
}

[ApiController]
public class ReportsController : ControllerBase
{
    [HttpGet("{id:int}")]
    public async Task<IActionResult> Get(int id, [FromQuery] string? q, [FromServices] IReports reports)
    {
        // ruleid: wdr-cs-sql-injection
        var bad = await conn.QueryAsync<Report>("SELECT * FROM R WHERE N = '" + q + "'");
        // ok: wdr-cs-sql-injection
        var good = await conn.QueryAsync<Report>("SELECT * FROM R WHERE N = @q", new { q });
        // ok: wdr-cs-sql-injection
        var other = await _mediator.QueryAsync(q);
        var report = await reports.FindByNameAsync(q);
        // ok: wdr-cs-path-traversal
        return PhysicalFile(report.Path, "application/pdf");
    }
}

[ApiController]
public class ColumnsController : ControllerBase
{
    [HttpGet]
    public IActionResult Sorted([FromQuery] string sort, [FromQuery] string other)
    {
        // ruleid: wdr-cs-sql-injection
        conn.Query("SELECT * FROM t ORDER BY " + sort);
        if (string.IsNullOrEmpty(sort) || !Columns.Contains(sort)) return BadRequest();
        // ok: wdr-cs-sql-injection
        conn.Query("SELECT * FROM t ORDER BY " + sort);
        // ruleid: wdr-cs-sql-injection
        conn.Query("SELECT * FROM t ORDER BY " + other);
        return Ok();
    }
}
