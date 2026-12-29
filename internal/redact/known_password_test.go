package redact

import (
	"strings"
	"testing"
)

func TestKnownPasswordInCode(t *testing.T) {
	Forget()
	defer Forget()
	o := Options{Secrets: true}
	const url = "https://example:password@example.org"
	if got, n := Mask(url, o); n != 1 || strings.Contains(got, ":password@") {
		t.Fatalf("URL password not masked: %s", got)
	}
	for _, code := range []string{
		"40:                 && u.password().is_none()",
		"client.get_password()", "fn password(&self) {}", "void set_password(int n);",
		"let  password = read();", "config.password = input;", "let mut password: String;",
		"std::string password;", "const x = password;", "call(user, password);",
	} {
		if got, _ := Mask(code, o); got != code {
			t.Errorf("%q became %q", code, got)
		}
	}
	for _, s := range []string{
		`{"password": "Example-Only-731"}`, `let password = "Example-Only-731";`,
	} {
		got, n := Mask(s, o)
		if n != 1 || !strings.Contains(got, "password") || strings.Contains(got, "Example-Only-731") {
			t.Errorf("identifier or secret: %s", got)
		}
	}
	for _, s := range []string{
		url, "password", "Bearer password", "the password is password", "token=password",
		`{"value":"password"}`, "curl -u example:password", "my password (private)",
		"Cookie: id=password;", "(password)",
	} {
		if got, n := Mask(s, o); n == 0 || strings.Contains(got, "password") {
			t.Errorf("exposed known value in %q: %q", s, got)
		}
	}
	got, n := Mask(`{"password":"password"}`, o)
	if n != 1 || !strings.HasPrefix(got, `{"password":"{{`) {
		t.Errorf("same name and value: %q", got)
	}
	body := []byte(`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"call1","content":"40: && u.password().is_none()\nhttps://example:password@example.org"}]}]}`)
	masked, n := MaskJSON(body, o)
	if n != 1 || !strings.Contains(string(masked), "u.password()") || strings.Contains(string(masked), ":password@") {
		t.Errorf("tool result: %s", masked)
	}
	if got, n := Mask("https://example:.password()@example.org", o); n != 1 || strings.Contains(got, ".password()") {
		t.Errorf("exposed a code-shaped password: %s", got)
	}
	o.Words = []string{"password"}
	if got, n := Mask("fn password(&self)", o); n == 0 || strings.Contains(got, "password") {
		t.Errorf("ignored masked word: %q", got)
	}
}
