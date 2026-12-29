package rules

import (
	"slices"
	"testing"
)

func TestJavaNamesReview1(t *testing.T) {
	got := reported(t, "java", map[string]string{
		"Old.java": `class Old {
  void f(javax.servlet.http.HttpServletRequest q) throws Exception {
    org.apache.commons.lang.SerializationUtils.deserialize(q.getInputStream());
  }
}
`,
		"Yaml.java": `class Load {
  void safe(javax.servlet.http.HttpServletRequest q) {
    org.yaml.snakeyaml.Yaml y = new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.SafeConstructor(o));
    y.load(q.getParameter("a"));
  }
  void unsafe(javax.servlet.http.HttpServletRequest q) {
    org.yaml.snakeyaml.Yaml y = new org.yaml.snakeyaml.Yaml();
    y.load(q.getParameter("a"));
  }
}
`,
		"Encoder.java": `class Encoder {
  Object e = new org.springframework.security.authentication.encoding.Md4PasswordEncoder();
  Object f = new org.springframework.security.authentication.encoding.LdapShaPasswordEncoder();
  Object g = new org.springframework.security.authentication.encoding.MessageDigestPasswordEncoder("MD5");
}
`,
	})
	for _, want := range []struct {
		file, rule string
		lines      []int
	}{
		{"Old.java", "wdr-java-unsafe-deserialization", []int{3}},
		{"Yaml.java", "wdr-java-unsafe-deserialization", []int{8}},
		{"Encoder.java", "wdr-java-weak-password-encoder", []int{2, 3, 4}},
	} {
		if lines := got[want.file][want.rule]; !slices.Equal(lines, want.lines) {
			t.Errorf("%s: %s on lines %v, want %v", want.file, want.rule, lines, want.lines)
		}
	}
}
