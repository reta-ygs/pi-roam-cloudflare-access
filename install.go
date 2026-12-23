package main

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

var payload = os.DirFS("/plugin")

func verify(out *os.Root, name string, entry fs.DirEntry) error {
	target, partial := strings.CutSuffix(name, ".part")
	source, err := fs.Stat(payload, target)
	if err != nil {
		return err
	}
	if entry.IsDir() && source.IsDir() && !partial {
		return nil
	}
	info, err := entry.Info()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 ||
		!source.Mode().IsRegular() || info.Size() > source.Size() {
		return fs.ErrInvalid
	}
	expected, err := fs.ReadFile(payload, target)
	if err != nil {
		return err
	}
	if partial {
		if _, err := out.Lstat(target); !os.IsNotExist(err) {
			return fs.ErrInvalid
		}
		expected = expected[:info.Size()]
	}
	actual, err := out.ReadFile(name)
	if err != nil || !bytes.Equal(actual, expected) {
		return fs.ErrInvalid
	}
	return nil
}

func install() error {
	info, err := os.Lstat("/out")
	if err != nil || !info.IsDir() {
		return fs.ErrInvalid
	}
	out, err := os.OpenRoot("/out")
	if err != nil {
		return err
	}
	defer out.Close()

	err = fs.WalkDir(out.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return verify(out, name, entry)
	})
	if err != nil {
		return err
	}

	return fs.WalkDir(payload, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return out.MkdirAll(name, 0755)
		}
		if _, err := out.Lstat(name); !os.IsNotExist(err) {
			return err
		}
		data, err := fs.ReadFile(payload, name)
		if err != nil {
			return err
		}
		if err := out.WriteFile(name+".part", data, 0644); err != nil {
			return err
		}
		return out.Rename(name+".part", name)
	})
}

func main() {
	if len(os.Args) != 1 || install() != nil {
		os.Stderr.WriteString("Cannot install plugin: expected a dedicated writable /out or a matching retry.\n")
		os.Exit(1)
	}
}
