package fixtures;

import java.io.*;
import java.nio.file.*;
import java.sql.*;
import java.util.zip.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
class UserController {
    private JdbcTemplate jdbcTemplate;
    private EntityManager em;
    private RestTemplate rest;

    @GetMapping("/users")
    public String users(@RequestParam String name, @RequestParam("page") int page, @RequestParam String sort) {
        // ruleid: wdr-java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
        // ruleid: wdr-java-sql-injection
        em.createQuery("FROM User u WHERE u.name = '" + name + "'");
        // ok: wdr-java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
        // ok: wdr-java-sql-injection
        em.createQuery("FROM User u WHERE u.name = :n").setParameter("n", name);
        // ok: wdr-java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users LIMIT 10 OFFSET " + page);
        if (!COLUMNS.contains(sort)) {
            throw new IllegalArgumentException("sort");
        }
        // ok: wdr-java-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users ORDER BY " + sort);
        // ruleid: wdr-java-xss-response
        return "<h1>Hello " + name + "</h1>";
    }

    @GetMapping("/safe")
    public String safe(@RequestParam String name) {
        // ok: wdr-java-xss-response
        return "<h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1>";
    }

    @PostMapping("/fetch")
    public String fetch(@RequestBody FetchRequest body, @PathVariable("id") String id) {
        // ruleid: wdr-java-ssrf
        rest.getForObject(body.getUrl(), String.class);
        // ok: wdr-java-ssrf
        rest.getForObject("https://api.example.com/users/" + id, String.class);
        // ok: wdr-java-ssrf
        return rest.postForObject("https://api.example.com/items", body, String.class);
    }

    @GetMapping("/go")
    public String go(@RequestParam String next) {
        if (next.isEmpty()) {
            // ok: wdr-java-open-redirect
            return "redirect:/users/" + next;
        }
        // ruleid: wdr-java-open-redirect
        return "redirect:" + next;
    }

    @PostMapping("/eval")
    public Object eval(@RequestParam String expr, @RequestParam String tpl) {
        ExpressionParser parser = new SpelExpressionParser();
        // ruleid: wdr-java-code-injection
        parser.parseExpression(expr).getValue();
        // ok: wdr-java-code-injection
        parser.parseExpression("name.length()").getValue();
        // ruleid: wdr-java-template-injection
        new Template("t", new StringReader(tpl), cfg);
        // ok: wdr-java-template-injection
        new Template("t", new StringReader("Hello ${name}"), cfg);
        return null;
    }
}

class LegacyServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        Statement st = connection.createStatement();
        // ruleid: wdr-java-sql-injection
        st.executeQuery("SELECT * FROM users WHERE id = " + id);
        // ok: wdr-java-sql-injection
        st.executeQuery("SELECT * FROM users WHERE id = " + Integer.parseInt(id));
        PreparedStatement ps = connection.prepareStatement("SELECT * FROM users WHERE id = ?");
        // ok: wdr-java-sql-injection
        ps.setString(1, id);
        // ruleid: wdr-java-command-injection
        Runtime.getRuntime().exec("ping " + request.getParameter("host"));
        // ruleid: wdr-java-command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.getParameter("host")).start();
        // ok: wdr-java-command-injection
        new ProcessBuilder("ping", "-c", "1", request.getParameter("host")).start();
        // ruleid: wdr-java-path-traversal
        new FileInputStream("/data/" + request.getParameter("file"));
        // ruleid: wdr-java-path-traversal
        Files.readAllBytes(Paths.get("/data", request.getParameter("file")));
        // ok: wdr-java-path-traversal
        new FileInputStream("/data/" + FilenameUtils.getName(request.getParameter("file")));
        Path target = BASE.resolve(request.getParameter("file")).normalize();
        if (!target.startsWith(BASE)) {
            throw new SecurityException("path");
        }
        // ok: wdr-java-path-traversal
        Files.readAllBytes(target);
        // ruleid: wdr-java-ssrf
        new URL(request.getParameter("url")).openStream();
        // ruleid: wdr-java-xss-response
        response.getWriter().println("<p>" + request.getParameter("q") + "</p>");
        // ok: wdr-java-xss-response
        response.getWriter().println("<p>" + Encode.forHtml(request.getParameter("q")) + "</p>");
        // ruleid: wdr-java-open-redirect
        response.sendRedirect(request.getParameter("next"));
        // ok: wdr-java-open-redirect
        response.sendRedirect(request.getContextPath() + "/home");
        // ruleid: wdr-java-unsafe-deserialization
        new ObjectInputStream(request.getInputStream()).readObject();
        // ok: wdr-java-unsafe-deserialization
        new ObjectMapper().readValue(request.getInputStream(), User.class);
        // ok: wdr-java-unsafe-deserialization
        new ObjectInputStream(new FileInputStream("cache.bin")).readObject();
    }
}

class Unzip {
    void unsafe(ZipInputStream in, File dest) throws IOException {
        ZipEntry entry = in.getNextEntry();
        File out = new File(dest, entry.getName());
        // ruleid: wdr-java-zip-slip
        new FileOutputStream(out);
    }

    void safe(ZipInputStream in, File dest) throws IOException {
        ZipEntry entry = in.getNextEntry();
        File out = new File(dest, entry.getName());
        if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) {
            throw new IOException("bad entry");
        }
        // ok: wdr-java-zip-slip
        new FileOutputStream(out);
    }
}

@Controller
class LookupController {
    private NamedParameterJdbcTemplate namedJdbc;

    @GetMapping("/doc/{id}")
    public void doc(@PathVariable String id, @RequestBody Map<String, Object> m) throws Exception {
        String sql = String.format("SELECT * FROM t WHERE a = '%s'", m.get("a"));
        // ruleid: wdr-java-sql-injection
        namedJdbc.query(sql, mapper);
        // ok: wdr-java-sql-injection
        namedJdbc.queryForObject("SELECT * FROM t WHERE id = :id", Map.of("id", id), Doc.class);
        Doc doc = docs.findById(id).orElseThrow();
        // ok: wdr-java-path-traversal
        Files.readAllBytes(doc.getPath());
    }
}

@Controller
class ColumnsController {
    private JdbcTemplate jdbc;

    @GetMapping("/sorted")
    public void sorted(@RequestParam String sort, @RequestParam String other) {
        // ruleid: wdr-java-sql-injection
        jdbc.query("SELECT * FROM t ORDER BY " + sort, mapper);
        if (sort == null || !COLUMNS.contains(sort)) return;
        // ok: wdr-java-sql-injection
        jdbc.query("SELECT * FROM t ORDER BY " + sort, mapper);
        // ruleid: wdr-java-sql-injection
        jdbc.query("SELECT * FROM t ORDER BY " + other, mapper);
    }
}

class DirectoryServlet extends HttpServlet {
    protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
        String name = r.getParameter("name");
        DirContext ctx = connect();
        // ruleid: wdr-java-ldap-injection
        ctx.search("ou=users", "(uid=" + name + ")", controls);
        // ok: wdr-java-ldap-injection
        ctx.search("ou=users", "(uid={0})", new Object[]{name}, controls);
        XPath xp = factory.newXPath();
        // ruleid: wdr-java-xpath-injection
        xp.evaluate("//user[@name='" + name + "']", doc);
        // ok: wdr-java-xpath-injection
        xp.evaluate("//user[@name=$name]", doc);
        String weak = Double.toString(Math.random());
        // ruleid: wdr-java-random-session-value
        s.addCookie(new Cookie("rememberMe", weak));
        // ok: wdr-java-random-session-value
        s.addCookie(new Cookie("rememberMe", Long.toString(new SecureRandom().nextLong())));
    }
}
