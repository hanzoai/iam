// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import "hanzo.ai/orm"

// Seal holds a value sealed under the seal key. A process whose key does not
// open it holds the wrong key (internal/seal.Check).
type Seal struct {
	orm.Model[Seal]

	Value string `json:"value"`
}
