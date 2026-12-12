package data

import _ "embed"

// AppsJSON contains the embedded application PQC knowledge base (data/apps.json).
//
//go:embed apps.json
var AppsJSON []byte
