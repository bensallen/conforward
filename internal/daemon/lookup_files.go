//go:build !cgo || osusergo

package daemon

// GroupLookup names the group lookup that os/user uses in this build.
const GroupLookup = "files"
