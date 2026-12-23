// Package schemas embeds canonical Sagad specification schemas.
package schemas

import _ "embed"

// OCSV01 contains the canonical Open Compensator Spec v0.1 JSON Schema (Draft 2020-12).
//
//go:embed ocs-v0.1.json
var OCSV01 []byte
