package web

import (
	"embed"
	"io/fs"
)

//go:embed static/*
var rawStaticFS embed.FS

// StaticFS returns the embedded web/static filesystem rooted at its contents.
func StaticFS() fs.FS {
	sub, err := fs.Sub(rawStaticFS, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
