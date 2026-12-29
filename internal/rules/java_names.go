package rules

import (
	"bytes"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// javaPackages holds the packages of the classes that the Java rules name.
var javaPackages = map[string][]string{
	"Algorithm":                    {"com.auth0.jwt.algorithms"},
	"Arrays":                       {"java.util"},
	"Cipher":                       {"javax.crypto"},
	"Collections":                  {"java.util"},
	"Cookie":                       {"javax.servlet.http", "jakarta.servlet.http"},
	"DigestUtils":                  {"org.apache.commons.codec.digest"},
	"DirContext":                   {"javax.naming.directory"},
	"DocumentBuilderFactory":       {"javax.xml.parsers"},
	"ExpressionParser":             {"org.springframework.expression"},
	"FileInputStream":              {"java.io"},
	"FileOutputStream":             {"java.io"},
	"FileReader":                   {"java.io"},
	"FileSystemResource":           {"org.springframework.core.io"},
	"FileWriter":                   {"java.io"},
	"FilenameUtils":                {"org.apache.commons.io"},
	"Files":                        {"java.nio.file"},
	"GroovyShell":                  {"groovy.lang"},
	"HttpGet":                      {"org.apache.http.client.methods", "org.apache.hc.client5.http.classic.methods"},
	"HttpPost":                     {"org.apache.http.client.methods", "org.apache.hc.client5.http.classic.methods"},
	"HttpRequest":                  {"java.net.http"},
	"HttpServletRequest":           {"javax.servlet.http", "jakarta.servlet.http"},
	"HttpServletResponse":          {"javax.servlet.http", "jakarta.servlet.http"},
	"HttpSession":                  {"javax.servlet.http", "jakarta.servlet.http"},
	"HttpsURLConnection":           {"javax.net.ssl"},
	"InsecureTrustManagerFactory":  {"io.netty.handler.ssl.util"},
	"InitialDirContext":            {"javax.naming.directory"},
	"InitialLdapContext":           {"javax.naming.ldap"},
	"JWT":                          {"com.auth0.jwt"},
	"JarEntry":                     {"java.util.jar"},
	"Jsoup":                        {"org.jsoup"},
	"Jwts":                         {"io.jsonwebtoken"},
	"LdapContext":                  {"javax.naming.ldap"},
	"LdapShaPasswordEncoder":       {"org.springframework.security.crypto.password", "org.springframework.security.authentication.encoding"},
	"LdapTemplate":                 {"org.springframework.ldap.core"},
	"List":                         {"java.util"},
	"MVEL":                         {"org.mvel2"},
	"Math":                         {"java.lang"},
	"Md4PasswordEncoder":           {"org.springframework.security.crypto.password", "org.springframework.security.authentication.encoding"},
	"MessageDigest":                {"java.security"},
	"MessageDigestPasswordEncoder": {"org.springframework.security.crypto.password", "org.springframework.security.authentication.encoding"},
	"ModelAndView":                 {"org.springframework.web.servlet"},
	"NoOpPasswordEncoder":          {"org.springframework.security.crypto.password"},
	"NoopHostnameVerifier":         {"org.apache.http.conn.ssl", "org.apache.hc.client5.http.ssl"},
	"ObjectInputStream":            {"java.io"},
	"Ognl":                         {"ognl"},
	"Path":                         {"java.nio.file"},
	"Paths":                        {"java.nio.file"},
	"PrintWriter":                  {"java.io"},
	"ProcessBuilder":               {"java.lang"},
	"Random":                       {"java.util"},
	"RandomAccessFile":             {"java.io"},
	"RandomStringUtils":            {"org.apache.commons.lang3", "org.apache.commons.lang"},
	"RedirectView":                 {"org.springframework.web.servlet.view"},
	"RestTemplate":                 {"org.springframework.web.client"},
	"Runtime":                      {"java.lang"},
	"SAXParserFactory":             {"javax.xml.parsers"},
	"SSLSession":                   {"javax.net.ssl"},
	"SafeConstructor":              {"org.yaml.snakeyaml.constructor"},
	"ScriptEngine":                 {"javax.script"},
	"SerializationUtils":           {"org.apache.commons.lang3", "org.apache.commons.lang", "org.springframework.util"},
	"SpelExpressionParser":         {"org.springframework.expression.spel.standard"},
	"StandardPasswordEncoder":      {"org.springframework.security.crypto.password"},
	"Statement":                    {"java.sql"},
	"StringReader":                 {"java.io"},
	"TarArchiveEntry":              {"org.apache.commons.compress.archivers.tar"},
	"Template":                     {"freemarker.template"},
	"ThreadLocalRandom":            {"java.util.concurrent"},
	"URL":                          {"java.net"},
	"URLEncoder":                   {"java.net"},
	"Velocity":                     {"org.apache.velocity.app"},
	"VelocityEngine":               {"org.apache.velocity.app"},
	"X509Certificate":              {"java.security.cert"},
	"XMLConstants":                 {"javax.xml"},
	"XMLDecoder":                   {"java.beans"},
	"XMLInputFactory":              {"javax.xml.stream"},
	"XPath":                        {"javax.xml.xpath"},
	"XPathFactory":                 {"javax.xml.xpath"},
	"XStream":                      {"com.thoughtworks.xstream"},
	"Yaml":                         {"org.yaml.snakeyaml"},
	"ZipEntry":                     {"java.util.zip"},
}

// javaToken matches a string literal, or a dotted name with its metavariables
// and annotations.
var javaToken = regexp.MustCompile(`"(?:\\.|[^"\\])*"|[\w$@.]+`)

// addJavaPackages rewrites Java rules so that a pattern with a class name also
// matches the name with its package. For Opengrep, new FileInputStream(x) and
// new java.io.FileInputStream(x) are different code.
func addJavaPackages(data []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	expandJavaNames(&doc)
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func expandJavaNames(n *yaml.Node) {
	switch n.Kind { // aliases point to nodes that are visited at their anchor
	case yaml.SequenceNode:
		var items []*yaml.Node
		for _, item := range n.Content {
			items = append(items, item)
			// All negative patterns must hold, so the others are siblings.
			if item.Kind == yaml.MappingNode && len(item.Content) == 2 && strings.HasPrefix(item.Content[0].Value, "pattern-not") {
				for _, text := range withPackages(item.Content[1]) {
					items = append(items, single(item.Content[0].Value, text))
				}
				continue
			}
			expandJavaNames(item)
		}
		n.Content = items
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.Value != "pattern" && key.Value != "pattern-inside" {
				expandJavaNames(value)
				continue
			}
			names := withPackages(value)
			if len(names) == 0 {
				continue
			}
			either := &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{single(key.Value, value.Value)}}
			for _, text := range names {
				either.Content = append(either.Content, single(key.Value, text))
			}
			n.Content[i], n.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Value: "pattern-either"}, either
		}
	default:
		for _, c := range n.Content {
			expandJavaNames(c)
		}
	}
}

func single(key, value string) *yaml.Node {
	text := &yaml.Node{}
	text.SetString(value)
	return &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: key}, text}}
}

// withPackages returns the pattern with package names, once for each set of
// packages, or nothing when it names no known class.
func withPackages(pattern *yaml.Node) []string {
	if pattern.Kind != yaml.ScalarNode {
		return nil
	}
	sets := 0
	for _, class := range javaClasses(pattern.Value) {
		sets = max(sets, len(javaPackages[class]))
	}
	var out []string
	for i := range sets {
		out = append(out, javaToken.ReplaceAllStringFunc(pattern.Value, func(token string) string {
			class, _, _ := strings.Cut(token, ".")
			packages := javaPackages[class]
			if len(packages) == 0 {
				return token
			}
			return packages[min(i, len(packages)-1)] + "." + token
		}))
	}
	return out
}

// javaClasses returns the class names in a pattern, known or not.
func javaClasses(pattern string) []string {
	var out []string
	for _, token := range javaToken.FindAllString(pattern, -1) {
		if token[0] >= 'A' && token[0] <= 'Z' {
			class, _, _ := strings.Cut(token, ".")
			out = append(out, class)
		}
	}
	return out
}
