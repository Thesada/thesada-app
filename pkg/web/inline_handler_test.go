package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// inlineHandler matches an on* attribute inside a tag, which the nonce CSP blocks.
var inlineHandler = regexp.MustCompile(`(?is)<[a-z][^<>]*\son[a-z]+\s*=`)

// jsURL matches a javascript: URL in an attribute, which the CSP blocks too.
var jsURL = regexp.MustCompile(`(?i)\b(href|src|action|formaction)\s*=\s*["']?\s*javascript:`)

// scriptHandler matches what our own static JS could build that the CSP blocks:
// an on* attribute in an HTML string, setAttribute("on..."), a javascript: URL.
var scriptHandler = regexp.MustCompile(`(?i)<[a-z][^<>]*\son[a-z]+\s*=|setAttribute\(\s*["'` + "`" + `]on[a-z]+|javascript:`)

// Every template wires events through the nonced layout listeners
// (data-confirm, data-submit, data-act, data-autosubmit), never inline.
func TestTemplatesCarryNoInlineHandlers(t *testing.T) {
	entries, err := fs.ReadDir(templatesFS, "templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".html") {
			continue
		}
		raw, err := templatesFS.ReadFile("templates/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range inlineHandler.FindAllString(string(raw), -1) {
			t.Errorf("%s: inline handler the CSP blocks: %q", e.Name(), m)
		}
		for _, m := range jsURL.FindAllString(string(raw), -1) {
			t.Errorf("%s: javascript: URL the CSP blocks: %q", e.Name(), m)
		}
	}
}

// Our own static scripts build no inline handler either. Vendored bundles
// (blockly/, *.min.js) are not ours to change and are skipped.
func TestStaticScriptsBuildNoInlineHandlers(t *testing.T) {
	scanned := 0
	err := fs.WalkDir(staticFS, "static/js", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "blockly" {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".min.js") {
			return nil
		}
		raw, err := staticFS.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for _, m := range scriptHandler.FindAllString(string(raw), -1) {
			t.Errorf("%s: builds an inline handler the CSP blocks: %q", path, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("no static script scanned, the walk reads nothing")
	}
}

// The patterns fire on what they guard against and pass the shapes we use.
func TestInlineHandlerPatternsFire(t *testing.T) {
	for _, bad := range []string{`<button onclick="go()">`, "<form\n  onsubmit='x()'>"} {
		if !inlineHandler.MatchString(bad) {
			t.Errorf("inlineHandler missed %q", bad)
		}
	}
	for _, bad := range []string{`<a href="javascript:alert(1)">`, `<form action='javascript:x()'>`} {
		if !jsURL.MatchString(bad) {
			t.Errorf("jsURL missed %q", bad)
		}
	}
	for _, bad := range []string{`el.innerHTML = '<button onclick="go()">'`, `b.setAttribute("onclick", "go()")`, `a.href = "javascript:void 0"`} {
		if !scriptHandler.MatchString(bad) {
			t.Errorf("scriptHandler missed %q", bad)
		}
	}
	for _, good := range []string{`<a href="/devices">`, `btn.addEventListener("click", go)`, `el.dataset.confirm = "x"`} {
		if inlineHandler.MatchString(good) || jsURL.MatchString(good) || scriptHandler.MatchString(good) {
			t.Errorf("pattern fired on %q", good)
		}
	}
}

// The enabled toggle submits on change and Remove asks first, both through
// the nonced layout listeners, since the CSP blocks inline handlers.
func TestLayoutFormListenersAutosubmitAndConfirm(t *testing.T) {
	runScriptHarness(t, "admin-mqtt.html", map[string]interface{}{
		"DefaultPattern": "thesada/acme/#", "TopicRoot": "thesada",
	}, "data-autosubmit", "testdata/form_events_script.js")
}
