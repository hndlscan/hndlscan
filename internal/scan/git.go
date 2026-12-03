package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // git object IDs, not a security use
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func gitCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	loc := []string{"-C", dir}
	if strings.HasPrefix(dir, gitDirMarker) {
		// Bare repositories are opened explicitly so that hardened
		// configurations (safe.bareRepository=explicit) keep working.
		loc = []string{"--git-dir", strings.TrimPrefix(dir, gitDirMarker)}
	}
	full := append(append(loc, "-c", "core.quotepath=off", "-c", "color.ui=never"), args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_PAGER=cat")
	return cmd
}

func gitOut(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := gitCmd(ctx, dir, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// GitAvailable reports whether the git binary can be executed.
func GitAvailable() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

// repoInfo describes a repository.
type repoInfo struct {
	top          string
	prefix       string // path of the scanned directory relative to top, with trailing "/"
	bare         bool
	objectFormat string
}

const gitDirMarker = "\x00gitdir:"

func looksBare(dir string) bool {
	for _, p := range []string{"HEAD", "objects", "refs"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			return false
		}
	}
	return true
}

func detectRepo(ctx context.Context, dir string) (repoInfo, bool) {
	out, err := gitOut(ctx, dir, "rev-parse", "--is-bare-repository", "--show-object-format")
	if err != nil && looksBare(dir) {
		explicit := gitDirMarker + dir
		if out, err = gitOut(ctx, explicit, "rev-parse", "--is-bare-repository", "--show-object-format"); err == nil {
			ri := repoInfo{top: explicit, bare: true, objectFormat: "sha1"}
			if f := strings.Fields(string(out)); len(f) >= 2 {
				ri.objectFormat = f[1]
			}
			return ri, true
		}
	}
	if err != nil {
		return repoInfo{}, false
	}
	lines := strings.Fields(string(out))
	ri := repoInfo{objectFormat: "sha1"}
	if len(lines) >= 1 {
		ri.bare = lines[0] == "true"
	}
	if len(lines) >= 2 {
		ri.objectFormat = lines[1]
	}
	if ri.bare {
		ri.top = dir
		return ri, true
	}
	// --show-prefix avoids comparing absolute paths, which differ on Windows
	// (8.3 short names, drive letter case, forward slashes).
	out, err = gitOut(ctx, dir, "rev-parse", "--show-toplevel", "--show-prefix")
	if err != nil {
		return repoInfo{}, false
	}
	parts := strings.SplitN(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n", 3)
	ri.top = strings.TrimSpace(parts[0])
	if len(parts) > 1 {
		ri.prefix = strings.TrimSpace(parts[1])
	}
	return ri, true
}

// blobID computes the git object ID of data, to match working-tree files
// against history.
func blobID(format string, data []byte) string {
	hdr := "blob " + strconv.Itoa(len(data)) + "\x00"
	if format == "sha256" {
		h := sha256.New()
		h.Write([]byte(hdr))
		h.Write(data)
		return hex.EncodeToString(h.Sum(nil))
	}
	h := sha1.New() //nolint:gosec
	h.Write([]byte(hdr))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

type blobRef struct {
	id   string
	path string
	size int64
}

// listBlobs returns every blob reachable from any ref, with a path, filtered
// by size.
func listBlobs(ctx context.Context, dir string, maxSize int64) (refs []blobRef, skippedLarge int, err error) {
	cmd := gitCmd(ctx, dir, "rev-list", "--objects", "--all")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, err
	}
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	paths := map[string]string{}
	var ids []string
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		id, p, ok := strings.Cut(line, " ")
		if !ok || p == "" {
			continue // commits have no path
		}
		if _, seen := paths[id]; !seen {
			paths[id] = p
			ids = append(ids, id)
		}
	}
	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "bad default revision") || strings.Contains(msg, "unknown revision") {
			return nil, 0, nil // empty repository
		}
		return nil, 0, fmt.Errorf("git rev-list: %v: %s", err, msg)
	}
	if len(ids) == 0 {
		return nil, 0, nil
	}

	check := gitCmd(ctx, dir, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)")
	check.Stderr = &stderr
	stdin, err := check.StdinPipe()
	if err != nil {
		return nil, 0, err
	}
	cout, err := check.StdoutPipe()
	if err != nil {
		return nil, 0, err
	}
	if err := check.Start(); err != nil {
		return nil, 0, err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, id := range ids {
			w.WriteString(id)
			w.WriteByte('\n')
		}
		w.Flush()
		stdin.Close()
	}()
	sc = bufio.NewScanner(cout)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[1] != "blob" {
			continue
		}
		size, _ := strconv.ParseInt(f[2], 10, 64)
		if size > maxSize {
			skippedLarge++
			continue
		}
		refs = append(refs, blobRef{id: f[0], path: paths[f[0]], size: size})
	}
	if err := check.Wait(); err != nil {
		return nil, 0, fmt.Errorf("git cat-file --batch-check: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return refs, skippedLarge, nil
}

// readBlobs streams blob contents to fn.
func readBlobs(ctx context.Context, dir string, refs []blobRef, fn func(blobRef, []byte)) error {
	if len(refs) == 0 {
		return nil
	}
	cmd := gitCmd(ctx, dir, "cat-file", "--batch")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, r := range refs {
			w.WriteString(r.id)
			w.WriteByte('\n')
		}
		w.Flush()
		stdin.Close()
	}()
	br := bufio.NewReaderSize(out, 1<<20)
	for _, r := range refs {
		hdr, err := br.ReadString('\n')
		if err != nil {
			break
		}
		f := strings.Fields(hdr)
		if len(f) < 3 {
			continue // "<id> missing"
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			break
		}
		buf := make([]byte, size+1) // content + trailing LF
		if _, err := io.ReadFull(br, buf); err != nil {
			break
		}
		fn(r, buf[:size])
	}
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("git cat-file --batch: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// headBlobs returns the set of blob IDs in HEAD.
func headBlobs(ctx context.Context, dir string) map[string]bool {
	out, err := gitOut(ctx, dir, "ls-tree", "-r", "-z", "HEAD")
	set := map[string]bool{}
	if err != nil {
		return set
	}
	for _, rec := range bytes.Split(out, []byte{0}) {
		meta, _, ok := bytes.Cut(rec, []byte("\t"))
		if !ok {
			continue
		}
		f := strings.Fields(string(meta))
		if len(f) == 3 && f[1] == "blob" {
			set[f[2]] = true
		}
	}
	return set
}

// firstCommits finds, in one pass over history, the oldest commit that
// introduced each of the given blob IDs.
func firstCommits(ctx context.Context, dir string, ids map[string]bool) map[string]commitRef {
	out := map[string]commitRef{}
	if len(ids) == 0 {
		return out
	}
	cmd := gitCmd(ctx, dir, "log", "--all", "--format=C %H %cI", "--raw", "--no-abbrev", "--no-renames")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return out
	}
	if err := cmd.Start(); err != nil {
		return out
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var cur commitRef
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "C "):
			f := strings.Fields(line)
			cur = commitRef{}
			if len(f) == 3 {
				if t, err := time.Parse(time.RFC3339, f[2]); err == nil {
					cur = commitRef{hash: f[1], when: t}
				}
			}
		case strings.HasPrefix(line, ":") && cur.hash != "":
			meta, _, _ := strings.Cut(line, "\t")
			f := strings.Fields(meta)
			if len(f) < 5 || !ids[f[3]] {
				continue
			}
			if prev, ok := out[f[3]]; !ok || cur.when.Before(prev.when) {
				out[f[3]] = cur
			}
		}
	}
	io.Copy(io.Discard, stdout)
	_ = cmd.Wait()
	return out
}

type commitRef struct {
	hash string
	when time.Time
}

// RemoteGitHub returns "owner/repo" if origin points to github.com.
func RemoteGitHub(ctx context.Context, dir string) string {
	out, err := gitOut(ctx, dir, "remote", "get-url", "origin")
	if err != nil {
		return ""
	}
	u := strings.TrimSpace(string(out))
	for _, pfx := range []string{"https://github.com/", "http://github.com/", "git@github.com:", "ssh://git@github.com/"} {
		if strings.HasPrefix(u, pfx) {
			r := strings.TrimSuffix(strings.TrimPrefix(u, pfx), ".git")
			if i := strings.Index(r, "@"); i >= 0 && strings.HasPrefix(pfx, "https") {
				r = r[i+1:]
			}
			return strings.Trim(r, "/")
		}
	}
	if i := strings.Index(u, "@github.com/"); i >= 0 {
		return strings.Trim(strings.TrimSuffix(u[i+len("@github.com/"):], ".git"), "/")
	}
	return ""
}
