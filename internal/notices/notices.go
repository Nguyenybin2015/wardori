// Package notices holds the licence texts of third-party software.
package notices

import _ "embed"

//go:embed THIRD_PARTY_NOTICES.txt
var Text string
