package rulebundle

import (
	"github.com/corazawaf/coraza/v3"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Deferred during Implementation First. Exercises actual native Include and
// file-backed matching, not a mocked parser. NOT_RUN.
func TestE012NativeCRSDependencyCapture(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "crs", "rules"), 0700); err != nil {
		t.Fatal(err)
	}
	entry := "/etc/waf/coraza.conf"
	files := map[string]string{"coraza.conf": "SecRuleEngine On\nSecAuditEngine Off\nInclude /etc/waf/crs/rules/*.conf\n", "crs/rules/REQUEST-100.conf": "SecRule REQUEST_URI \"@pmFromFile words.data\" \\\n \"id:12345,phase:1,deny,status:403\"\n", "crs/rules/words.data": "blockedword\n"}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := Capture(dir, entry)
	if err != nil {
		t.Fatal(err)
	}
	text, err := Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Files) != 3 || len(decoded.Globs) != 1 {
		t.Fatal("incomplete native closure")
	}
	if err = os.WriteFile(filepath.Join(dir, "crs/rules/words.data"), []byte("changedword\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root := decoded.FS()
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectivesFromFile(decoded.Entry))
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := w.(io.Closer); ok {
		defer c.Close()
	}
	if err = root.Check(); err != nil {
		t.Fatal(err)
	}
	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/blockedword", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.test")
	if tx.ProcessRequestHeaders() == nil {
		t.Fatal("frozen data lost")
	}
	changed, err := Capture(dir, entry)
	if err != nil {
		t.Fatal(err)
	}
	newText, err := Encode(changed)
	if err != nil || newText == text {
		t.Fatal("data-only version change not captured")
	}
	delete(decoded.Files, "/etc/waf/crs/rules/words.data")
	if _, err = coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(decoded.FS()).WithDirectivesFromFile(decoded.Entry)); err == nil {
		t.Fatal("missing data silently accepted")
	}
}

// The crs-setup.conf of CRS 3.3.x and the 4.0 release candidates sets
// SecCollectionTimeout (later 4.x does not). Coraza accepts it and does nothing
// with it, so a CRS 4 site that kept an old setup file must stay capturable.
func TestOldCRSSetupDirectiveIsCaptured(t *testing.T) {
	capture := func(line string) error {
		dir := t.TempDir()
		for name, text := range map[string]string{"coraza.conf": "SecRuleEngine On\nInclude /etc/waf/crs-setup.conf\n", "crs-setup.conf": line + "\nSecAction \"id:900990,phase:1,pass,nolog,setvar:tx.crs_setup_version=470\"\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		b, err := Capture(dir, "/etc/waf/coraza.conf")
		if err != nil {
			return err
		}
		text, err := Encode(b)
		if err != nil {
			return err
		}
		_, err = Decode(text)
		return err
	}
	if err := capture("SecCollectionTimeout 600"); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"SecDataDir /tmp", "SecDebugLog /tmp/x", "SecUploadDir /tmp"} {
		if capture(line) == nil {
			t.Errorf("%s must stay refused", line)
		}
	}
}
