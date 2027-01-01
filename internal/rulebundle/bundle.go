// Package rulebundle captures the files actually resolved by Coraza's native
// SecLang parser. The same closed filesystem is used at replay and activation.
// Inputs must be independently reviewed, trusted CRS configurations; this is
// not an arbitrary SecLang sandbox or protection against a privileged writer.
package rulebundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
)

const Prefix = "waf-crs-bundle-v1\n"
const MaxEncoded = 8 << 20
const maxRaw = 5 << 20
const maxFiles = 1024
const maxGlobs = 256

// Logical paths are the original absolute paths in the installed ruleset.
// A capture of a staged directory can use the same logical root, without
// changing relative Include or operator resolution semantics.
type Bundle struct {
	Entry string              `json:"entry"`
	Files map[string][]byte   `json:"files"`
	Globs map[string][]string `json:"globs"`
}

func Is(text string) bool { return strings.HasPrefix(text, Prefix) }
func validName(name string) bool {
	if len(name) > 1024 || !strings.HasPrefix(name, "/") || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00\r\n*?[") || !utf8.ValidString(name) {
		return false
	}
	return name != "/"
}
func allowedFile(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".conf.example") || strings.HasSuffix(name, ".data") || strings.HasSuffix(name, ".txt")
}
func configFile(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".conf") || strings.HasSuffix(strings.ToLower(name), ".conf.example")
}
func within(root, name string) bool { return root != "/" && strings.HasPrefix(name, root+"/") }

// Restrict file-reading input to conventional CRS configuration and data.
// Other filesystem/network/script directives are not admitted. Keep engine,
// logging and other non-rule settings separate from rule changes.
var ruleDirectives = map[string]bool{"secrule": true, "secaction": true, "secmarker": true, "seccomponentsignature": true, "secruleremovebyid": true, "secruleremovebytag": true, "secruleremovebymsg": true, "secruleupdatetargetbyid": true, "secruleupdatetargetbytag": true, "secruleupdatetargetbymsg": true, "secruleupdateactionbyid": true, "secdataset": true}
var settings = map[string]bool{"secruleengine": true, "secrequestbodyaccess": true, "secrequestbodylimit": true, "secrequestbodynofileslimit": true, "secrequestbodyinmemorylimit": true, "secrequestbodylimitaction": true, "secresponsebodyaccess": true, "secresponsebodylimit": true, "secresponsebodylimitaction": true, "secresponsebodymimetype": true, "secresponsebodymimetypesclear": true, "secargumentslimit": true, "secauditengine": true, "secauditlog": true, "secauditlogparts": true, "secauditlogrelevantstatus": true, "secauditlogformat": true, "secdefaultaction": true, "secargumentseparator": true, "secpcrematchlimit": true, "secpcrematchlimitrecursion": true, "secrequestbodyjsondepthlimit": true, "seccollectiontimeout": true}
var forbiddenRule = regexp.MustCompile(`(?i)(?:@(?:inspectfile|rbl|geolookup|fuzzyhash|validateschema|validatedtd)\b|(?:^|[,"\s])exec\s*:)`)

// Logical statements retain CRS continuation syntax. This check is a custody
// boundary, not a replacement for Coraza's full parser.
func inspectConfig(data []byte) ([]string, error) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("invalid rule configuration bytes")
	}
	var stable []string
	var pending string
	for _, raw := range strings.Split(string(data), "\n") {
		if len(raw) > 60<<10 {
			return nil, errors.New("oversized raw SecLang line")
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 64<<10 {
			return nil, errors.New("oversized SecLang line")
		}
		pending += strings.TrimSuffix(line, "\\")
		if len(pending) > 256<<10 {
			return nil, errors.New("oversized SecLang statement")
		}
		if strings.HasSuffix(line, "\\") {
			continue
		}
		st := pending
		pending = ""
		fields := strings.Fields(st)
		if len(fields) < 2 {
			return nil, errors.New("invalid SecLang statement")
		}
		dir := strings.ToLower(fields[0])
		if dir == "include" {
			arg := strings.Trim(strings.TrimSpace(st[len(fields[0]):]), "\"")
			if !configFile(arg) || strings.ContainsAny(arg, "%{}\\\x00\r\n") {
				return nil, errors.New("unsupported Include target")
			}
			continue
		}
		if ruleDirectives[dir] {
			if forbiddenRule.MatchString(st) || strings.Contains(st, "`") && dir == "secdataset" {
				return nil, errors.New("unsupported external rule operation")
			}
			continue
		}
		if !settings[dir] {
			return nil, errors.New("unsupported configuration directive")
		}
		stable = append(stable, st)
	}
	if pending != "" {
		return nil, errors.New("unfinished SecLang continuation")
	}
	return stable, nil
}

func (b Bundle) validate() error {
	if !validName(b.Entry) || !configFile(b.Entry) || len(b.Files) == 0 || len(b.Files) > maxFiles || len(b.Globs) > maxGlobs {
		return errors.New("invalid bundle inventory")
	}
	root := path.Dir(b.Entry)
	total := 0
	for name, data := range b.Files {
		if !validName(name) || !within(root, name) || !allowedFile(name) {
			return errors.New("invalid bundle file")
		}
		total += len(data)
		if total > maxRaw {
			return errors.New("bundle capacity exceeded")
		}
		if !configFile(name) {
			for _, line := range bytes.Split(data, []byte{'\n'}) {
				if len(line) > 60<<10 {
					return errors.New("oversized operator data line")
				}
			}
		}
		if configFile(name) {
			if _, e := inspectConfig(data); e != nil {
				return e
			}
		}
	}
	if _, ok := b.Files[b.Entry]; !ok {
		return errors.New("missing entry")
	}
	for pattern, names := range b.Globs {
		if len(pattern) > 1024 || !within(root, pattern) || path.Clean(pattern) != pattern || !strings.Contains(pattern, "*") || strings.ContainsAny(pattern, "\\\x00\r\n") || len(names) == 0 || len(names) > maxFiles {
			return errors.New("invalid Include glob")
		}
		for i, name := range names {
			match, e := path.Match(pattern, name)
			if e != nil || !match || (i > 0 && names[i-1] >= name) {
				return errors.New("invalid glob result")
			}
			if _, ok := b.Files[name]; !ok {
				return errors.New("missing glob dependency")
			}
		}
		// A hidden additional match must not silently change Include semantics.
		for name := range b.Files {
			if match, _ := path.Match(pattern, name); match {
				i := sort.SearchStrings(names, name)
				if i == len(names) || names[i] != name {
					return errors.New("incomplete glob inventory")
				}
			}
		}
	}
	return nil
}
func Encode(b Bundle) (string, error) {
	if e := b.validate(); e != nil {
		return "", e
	}
	raw, e := json.Marshal(b)
	if e != nil {
		return "", e
	}
	if len(raw)+len(Prefix) > MaxEncoded {
		return "", errors.New("encoded bundle too large")
	}
	return Prefix + string(raw), nil
}
func Decode(text string) (Bundle, error) {
	var b Bundle
	if !Is(text) || len(text) > MaxEncoded {
		return b, errors.New("invalid bundle encoding")
	}
	d := json.NewDecoder(strings.NewReader(strings.TrimPrefix(text, Prefix)))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF {
		return b, errors.New("invalid bundle JSON")
	}
	canonical, e := Encode(b)
	if e != nil || canonical != text {
		return b, errors.New("noncanonical or invalid bundle")
	}
	return b, nil
}

// StableSettings compares non-rule directives, including settings in Includes.
// The root file identity is fixed; CRS signatures and rule definitions may change.
func (b Bundle) StableSettings() (string, error) {
	text, e := b.VectorText()
	if e != nil {
		return "", e
	}
	st, e := inspectConfig([]byte(text))
	if e != nil {
		return "", e
	}
	return strings.Join(st, "\n"), nil
}

// Filesystem implements the native parser's absolute-path FS convention.
// No OS fallback is available on a frozen bundle. Missing probes may be normal
// operator resolution attempts; missing Include glob is always an error.
type Filesystem struct {
	bundle  Bundle
	source  *os.Root
	read    map[string]bool
	glob    map[string]bool
	failure error
	size    int
}

func (b Bundle) FS() *Filesystem {
	return &Filesystem{bundle: b, read: map[string]bool{}, glob: map[string]bool{}}
}
func (f *Filesystem) refuse(err error) error {
	if f.failure == nil {
		f.failure = err
	}
	return err
}
func (f *Filesystem) normalize(name string) string {
	if !strings.HasPrefix(name, "/") {
		for _, part := range strings.Split(name, "/") {
			if part == ".." {
				return ""
			}
		}
		return path.Join(path.Dir(f.bundle.Entry), name)
	}
	return name
}
func (f *Filesystem) safeRelative(name string) (string, error) {
	root := path.Dir(f.bundle.Entry)
	if !validName(name) || !within(root, name) || !allowedFile(name) {
		return "", fs.ErrNotExist
	}
	return strings.TrimPrefix(name, root+"/"), nil
}
func (f *Filesystem) ReadFile(name string) ([]byte, error) {
	name = f.normalize(name)
	if b, ok := f.bundle.Files[name]; ok {
		f.read[name] = true
		return bytes.Clone(b), nil
	}
	if f.source == nil {
		return nil, fs.ErrNotExist
	}
	rel, e := f.safeRelative(name)
	if e != nil {
		return nil, e
	}
	// Root protects against directory escape; reject symlink components even
	// inside the root. Re-read metadata around capture; no coherent privileged
	// concurrent-writer guarantee is claimed.
	for p := rel; p != "."; p = path.Dir(p) {
		st, e := f.source.Lstat(p)
		if e != nil {
			return nil, e
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return nil, f.refuse(errors.New("symlink dependency refused"))
		}
	}
	st, e := f.source.Lstat(rel)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > int64(maxRaw-f.size) || len(f.bundle.Files) >= maxFiles {
		return nil, f.refuse(errors.New("invalid or oversized dependency"))
	}
	r, e := f.source.Open(rel)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	opened, e := r.Stat()
	if e != nil || !os.SameFile(st, opened) || !opened.Mode().IsRegular() {
		return nil, f.refuse(errors.New("dependency identity changed"))
	}
	b, e := io.ReadAll(io.LimitReader(r, st.Size()+1))
	after, ae := r.Stat()
	if e != nil || ae != nil || int64(len(b)) != st.Size() || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return nil, f.refuse(errors.New("dependency changed during capture"))
	}
	if configFile(name) {
		if _, e := inspectConfig(b); e != nil {
			return nil, f.refuse(e)
		}
	}
	f.size += len(b)
	f.bundle.Files[name] = b
	f.read[name] = true
	return bytes.Clone(b), nil
}

type memoryFile struct {
	*bytes.Reader
	name string
	size int64
}

func (f *memoryFile) Close() error               { return nil }
func (f *memoryFile) Stat() (fs.FileInfo, error) { return f, nil }
func (f *memoryFile) Name() string               { return path.Base(f.name) }
func (f *memoryFile) Size() int64                { return f.size }
func (f *memoryFile) Mode() fs.FileMode          { return 0400 }
func (f *memoryFile) ModTime() time.Time         { return time.Time{} }
func (f *memoryFile) IsDir() bool                { return false }
func (f *memoryFile) Sys() any                   { return nil }
func (f *Filesystem) Open(name string) (fs.File, error) {
	b, e := f.ReadFile(name)
	if e != nil {
		return nil, e
	}
	return &memoryFile{Reader: bytes.NewReader(b), name: name, size: int64(len(b))}, nil
}
func (f *Filesystem) Glob(pattern string) ([]string, error) {
	pattern = f.normalize(pattern)
	root := path.Dir(f.bundle.Entry)
	if names, ok := f.bundle.Globs[pattern]; ok {
		f.glob[pattern] = true
		return append([]string(nil), names...), nil
	}
	if f.source == nil {
		return nil, f.refuse(errors.New("unbound Include glob"))
	}
	if !within(root, pattern) || path.Clean(pattern) != pattern || len(f.bundle.Globs) >= maxGlobs || strings.ContainsAny(pattern, "\\\x00\r\n") {
		return nil, f.refuse(errors.New("invalid Include glob"))
	}
	// Common CRS globs have a fixed directory and wildcard filename. Do not
	// walk arbitrary recursive glob expressions or the entire host tree.
	dir := path.Dir(pattern)
	if strings.ContainsAny(dir, "*?[") {
		return nil, f.refuse(errors.New("unsupported wildcard directory"))
	}
	rel := strings.TrimPrefix(dir, root+"/")
	if dir == root {
		rel = "."
	}
	for p := rel; p != "."; p = path.Dir(p) {
		st, e := f.source.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 {
			return nil, f.refuse(errors.New("unsafe Include directory"))
		}
	}
	d, e := f.source.Open(rel)
	if e != nil {
		return nil, f.refuse(e)
	}
	entries, e := d.ReadDir(maxFiles + 1)
	d.Close()
	if e != nil && e != io.EOF {
		return nil, f.refuse(e)
	}
	if len(entries) > maxFiles {
		return nil, f.refuse(errors.New("Include directory too large"))
	}
	names := []string{}
	for _, ent := range entries {
		n := path.Join(dir, ent.Name())
		match, e := path.Match(pattern, n)
		if e != nil {
			return nil, f.refuse(e)
		}
		if match {
			if _, e := f.ReadFile(n); e != nil {
				return nil, f.refuse(e)
			}
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, f.refuse(errors.New("empty Include glob"))
	}
	f.bundle.Globs[pattern] = names
	f.glob[pattern] = true
	return append([]string(nil), names...), nil
}
func (f *Filesystem) Check() error {
	if f.failure != nil {
		return f.failure
	}
	if len(f.read) != len(f.bundle.Files) || len(f.glob) != len(f.bundle.Globs) {
		return errors.New("unused or incomplete dependency inventory")
	}
	return nil
}

// Capture uses the same parser as the runtime, with audit disabled only for
// offline dependency collection. The returned immutable snapshot is recompiled
// before use. The supplied directory must be an isolated trusted rule tree.
func Capture(sourceDir, logicalEntry string) (Bundle, error) {
	var zero Bundle
	if !validName(logicalEntry) || path.Dir(logicalEntry) == "/" || !configFile(logicalEntry) {
		return zero, errors.New("invalid logical entry")
	}
	abs, e := filepath.Abs(sourceDir)
	if e != nil {
		return zero, e
	}
	real, e := filepath.EvalSymlinks(abs)
	if e != nil || real != abs {
		return zero, errors.New("unsafe capture root")
	}
	root, e := os.OpenRoot(abs)
	if e != nil {
		return zero, e
	}
	defer root.Close()
	return CaptureRoot(root, logicalEntry)
}

// CaptureRoot uses a trusted directory descriptor already confined by the
// offline caller. The caller owns and closes root; no host fallback.
func CaptureRoot(root *os.Root, logicalEntry string) (Bundle, error) {
	var zero Bundle
	if root == nil || !validName(logicalEntry) || path.Dir(logicalEntry) == "/" || !configFile(logicalEntry) {
		return zero, errors.New("invalid capture root or entry")
	}
	b := Bundle{Entry: logicalEntry, Files: map[string][]byte{}, Globs: map[string][]string{}}
	f := b.FS()
	f.source = root
	w, e := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(f).WithDirectivesFromFile(logicalEntry).WithDirectives("\nSecAuditEngine Off\n"))
	if e != nil {
		return zero, e
	}
	if closer, ok := w.(io.Closer); ok {
		defer closer.Close()
	}
	if e = f.Check(); e != nil {
		return zero, e
	}
	if e = b.validate(); e != nil {
		return zero, e
	}
	if _, e = b.VectorText(); e != nil {
		return zero, e
	}
	return b, nil
}

// VectorText expands only the already-captured configuration files in their
// recorded Include order. It is never used as the Coraza input. The native
// parser's actual root FS remains authoritative for the WAF. Refuse ambiguous
// repeated/cyclic includes rather than enable vector skips on an approximation.
func (b Bundle) VectorText() (string, error) {
	var result strings.Builder
	seen := map[string]bool{}
	var walk func(string) error
	walk = func(name string) error {
		if seen[name] || len(seen) >= maxFiles {
			return errors.New("ambiguous repeated Include")
		}
		seen[name] = true
		raw, ok := b.Files[name]
		if !ok || !configFile(name) {
			return errors.New("missing configuration dependency")
		}
		var st string
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasSuffix(line, "\\") {
				st += strings.TrimSuffix(line, "\\")
				continue
			}
			st += line
			fields := strings.Fields(st)
			if len(fields) > 1 && strings.EqualFold(fields[0], "include") {
				arg := strings.Trim(strings.TrimSpace(st[len(fields[0]):]), "\"")
				if strings.Contains(arg, "*") {
					if !strings.HasPrefix(arg, "/") {
						arg = path.Join(path.Dir(b.Entry), arg)
					}
					names, ok := b.Globs[arg]
					if !ok {
						return errors.New("missing captured glob")
					}
					for _, n := range names {
						if e := walk(n); e != nil {
							return e
						}
					}
				} else {
					if !strings.HasPrefix(arg, "/") {
						arg = path.Join(path.Dir(name), arg)
					}
					if e := walk(arg); e != nil {
						return e
					}
				}
			} else {
				result.WriteString(st)
				result.WriteByte('\n')
			}
			st = ""
		}
		if st != "" {
			return errors.New("unfinished rule statement")
		}
		return nil
	}
	if e := walk(b.Entry); e != nil {
		return "", e
	}
	return result.String(), nil
}
