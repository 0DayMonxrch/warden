package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
	"github.com/0DayMonxrch/warden/pkg/report"
)

// Limits for one folder scan. The parser limits each file, but many small files that expand
// through aliases could still exhaust memory together.
const (
	maxFolderFiles = 1000
	maxFolderNodes = 1_000_000
)

// loadFolder parses every manifest below dir. Files are read in lexical order, so the same
// folder always gives the same report. Files that are not manifests are returned as skipped;
// a file that cannot be read fails the scan, because it must not look clean.
func loadFolder(ctx context.Context, dir string) ([]kubernetes.Object, []report.SkippedFile, error) {
	// os.Root refuses to open anything outside dir, even if a file is replaced by a
	// symlink during the scan.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()

	var (
		objs    []kubernetes.Object
		skipped []report.SkippedFile
		files   int
		nodes   int
	)
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir, name)
		skip := func(reason string) error {
			skipped = append(skipped, report.SkippedFile{File: path, Reason: reason})
			return nil
		}

		ext := strings.ToLower(filepath.Ext(name))
		isYAML := ext == ".yml" || ext == ".yaml"
		switch {
		case entry.IsDir():
			return nil
		case entry.Type()&fs.ModeSymlink != 0:
			return skip("symbolic link")
		case ext == ".json":
			return skip("JSON is not supported")
		case !isYAML:
			return nil
		case !entry.Type().IsRegular(): // opening a named pipe would block
			return skip("not a regular file")
		}

		if files++; files > maxFolderFiles {
			return fmt.Errorf("folder has more than %d YAML files", maxFolderFiles)
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := readLimited(f)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", path, err)
		}
		found, err := kubernetes.ParseBytes(data, path)
		if errors.Is(err, kubernetes.ErrNotManifest) {
			return skip("not a Kubernetes manifest")
		}
		if err != nil {
			return fmt.Errorf("cannot read manifest: %w", err)
		}
		for _, obj := range found {
			nodes += countNodes(obj.Node)
		}
		if nodes > maxFolderNodes {
			return fmt.Errorf("folder is too large: manifests expand to more than %d nodes", maxFolderNodes)
		}
		objs = append(objs, found...)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(objs) == 0 {
		return nil, nil, fmt.Errorf("no Kubernetes manifests in folder %s", dir)
	}
	return objs, skipped, nil
}

func countNodes(n *yaml.Node) int {
	count := 1
	for _, child := range n.Content {
		count += countNodes(child)
	}
	return count
}
