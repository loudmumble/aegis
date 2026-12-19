package dataset

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SumsFile lists the SHA-256 of every file of a published dataset.
const SumsFile = "SHA256SUMS"

// Check validates a dataset: the manifest opens, every scenario listed in
// a split has a valid labels.json whose id matches its directory, ids are
// unique within a split, and each scenario has some input.
func Check(root string) ([]string, error) {
	ds, err := Open(root)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, split := range ds.splitNames() {
		seen := map[string]bool{}
		for _, id := range ds.Manifest.Splits[split] {
			if seen[id] {
				problems = append(problems, fmt.Sprintf("%s: listed twice in split %s", id, split))
			}
			seen[id] = true
			dir := filepath.Join(root, split, id)
			l, err := ReadLabels(filepath.Join(dir, "labels.json"))
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			if l.ID != id {
				problems = append(problems, fmt.Sprintf("%s: labels.json says id %q", id, l.ID))
			}
			s := Scenario{Dir: dir, Split: split, Labels: l}
			if len(s.Files("pcap")) == 0 && len(s.Files("zeek")) == 0 {
				problems = append(problems, fmt.Sprintf("%s: no capture.pcap, zeek/ or logs/", id))
			}
		}
	}
	return problems, nil
}

// datasetFiles lists every regular file under root, relative and sorted,
// leaving out SHA256SUMS.
func datasetFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: symlinks are not allowed in a dataset", p)
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel != SumsFile {
			files = append(files, rel)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WriteSums writes SHA256SUMS (sha256sum format) for every file of the dataset.
func WriteSums(root string) error {
	files, err := datasetFiles(root)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, rel := range files {
		sum, err := sha256File(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", sum, rel)
	}
	return os.WriteFile(filepath.Join(root, SumsFile), []byte(b.String()), 0o644)
}

// VerifySums checks SHA256SUMS: every listed file must exist with the
// listed hash, and no file may be unlisted. It returns one line per problem.
func VerifySums(root string) ([]string, error) {
	f, err := os.Open(filepath.Join(root, SumsFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	listed := map[string]bool{}
	var problems []string
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		sum, rel, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || rel == "" {
			return nil, fmt.Errorf("%s line %d: not in sha256sum format", SumsFile, n)
		}
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
		if clean != rel || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("%s line %d: unsafe path %q", SumsFile, n, rel)
		}
		listed[rel] = true
		got, err := sha256File(filepath.Join(root, filepath.FromSlash(rel)))
		switch {
		case err != nil:
			problems = append(problems, "missing: "+rel)
		case got != strings.ToLower(sum):
			problems = append(problems, "changed: "+rel)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	files, err := datasetFiles(root)
	if err != nil {
		return nil, err
	}
	for _, rel := range files {
		if !listed[rel] {
			problems = append(problems, "not listed: "+rel)
		}
	}
	return problems, nil
}

// Pack checks the dataset, writes SHA256SUMS and packs it into a gzipped
// tar at out. The archive is reproducible: entries are sorted and carry a
// fixed time, owner and mode, so the same dataset gives the same bytes.
func Pack(root, out string) error {
	problems, err := Check(root)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("dataset has problems:\n  %s", strings.Join(problems, "\n  "))
	}
	if err := WriteSums(root); err != nil {
		return err
	}
	files, err := datasetFiles(root)
	if err != nil {
		return err
	}
	files = append([]string{SumsFile}, files...)
	absOut, _ := filepath.Abs(out)
	absRoot, _ := filepath.Abs(root)
	if strings.HasPrefix(absOut, absRoot+string(filepath.Separator)) {
		return fmt.Errorf("output %s is inside the dataset", out)
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	gz.ModTime = time.Unix(0, 0)
	tw := tar.NewWriter(gz)
	prefix := filepath.Base(absRoot)
	epoch := time.Unix(0, 0)
	dirs := map[string]bool{}
	writeDir := func(d string) error {
		if dirs[d] {
			return nil
		}
		dirs[d] = true
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, ModTime: epoch, Format: tar.FormatPAX})
	}
	if err := writeDir(prefix); err != nil {
		f.Close()
		return err
	}
	for _, rel := range files {
		parts := strings.Split(rel, "/")
		for i := 1; i < len(parts); i++ {
			if err := writeDir(prefix + "/" + strings.Join(parts[:i], "/")); err != nil {
				f.Close()
				return err
			}
		}
		p := filepath.Join(root, filepath.FromSlash(rel))
		st, err := os.Stat(p)
		if err != nil {
			f.Close()
			return err
		}
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: prefix + "/" + rel, Mode: 0o644, Size: st.Size(), ModTime: epoch, Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			f.Close()
			return err
		}
		_, err = io.Copy(tw, src)
		src.Close()
		if err != nil {
			f.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// AddOptions describe a capture or log set to label and add to a dataset.
type AddOptions struct {
	Split  string
	Labels Labels
	Files  []string // pcap/pcapng become capture.pcap; directories become zeek/ (logs) ; *.log text logs go to logs/
	// ZeekDir is used for a directory input (default "zeek").
	ZeekDir string
}

// Add copies real captures or logs into a dataset as a new labeled
// scenario and lists it in the manifest. This is how lab captures replace
// the synthetic corpus over time.
func Add(root string, o AddOptions) (string, error) {
	ds, err := Open(root)
	if err != nil {
		return "", err
	}
	l := o.Labels
	if l.Version == "" {
		l.Version = FormatVersion
	}
	if err := l.Validate(); err != nil {
		return "", err
	}
	if o.Split == "" {
		return "", fmt.Errorf("a split is needed")
	}
	if strings.ContainsAny(l.ID, `/\`) || l.ID == "." || l.ID == ".." || strings.ContainsAny(o.Split, `/\`) || o.Split == "." || o.Split == ".." {
		return "", fmt.Errorf("id and split must be plain names")
	}
	for _, id := range ds.Manifest.Splits[o.Split] {
		if id == l.ID {
			return "", fmt.Errorf("scenario %s already exists in split %s", l.ID, o.Split)
		}
	}
	if len(o.Files) == 0 {
		return "", fmt.Errorf("no input files")
	}
	dir := filepath.Join(root, o.Split, l.ID)
	if _, err := os.Stat(dir); err == nil {
		return "", fmt.Errorf("%s already exists", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	zeekDir := o.ZeekDir
	if zeekDir == "" {
		zeekDir = "zeek"
	}
	cleanup := func(err error) (string, error) {
		_ = os.RemoveAll(dir)
		return "", err
	}
	pcaps := 0
	for _, in := range o.Files {
		st, err := os.Stat(in)
		if err != nil {
			return cleanup(err)
		}
		switch {
		case st.IsDir():
			if err := copyTree(in, filepath.Join(dir, zeekDir)); err != nil {
				return cleanup(err)
			}
		case strings.HasSuffix(in, ".pcap") || strings.HasSuffix(in, ".pcapng"):
			pcaps++
			if pcaps > 1 {
				return cleanup(fmt.Errorf("one capture per scenario (merge with mergecap first)"))
			}
			if err := copyFile(in, filepath.Join(dir, "capture.pcap")); err != nil {
				return cleanup(err)
			}
		default:
			if err := copyFile(in, filepath.Join(dir, "logs", filepath.Base(in))); err != nil {
				return cleanup(err)
			}
		}
	}
	if err := WriteLabels(filepath.Join(dir, "labels.json"), l); err != nil {
		return cleanup(err)
	}
	m := ds.Manifest
	if m.Splits == nil {
		m.Splits = map[string][]string{}
	}
	if m.Classes == nil {
		m.Classes = map[string]int{}
	}
	m.Splits[o.Split] = append(m.Splits[o.Split], l.ID)
	m.Classes[l.Class]++
	if !l.Synthetic {
		m.Synthetic = false
	}
	if err := WriteManifest(root, m); err != nil {
		return cleanup(err)
	}
	return dir, nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		return copyFile(p, filepath.Join(dst, rel))
	})
}
