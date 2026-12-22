// Package migrations embeds autosre's SQL schema so the binary applies it at
// startup with no separately deployed copy to drift.
package migrations

import "embed"

// FS holds every numbered migration; lexical filename order is version order.
//
//go:embed *.sql
var FS embed.FS

// LockName names the cluster-wide advisory lock replicas contend for while
// migrating; every replica must agree on it.
const LockName = "autosre-migrations"
