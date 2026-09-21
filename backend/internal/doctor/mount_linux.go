//go:build linux

package doctor

import "syscall"

// stRdonly is ST_RDONLY, the "mounted read-only" flag statfs reports.
const stRdonly = 0x1

// readOnlyMount reports whether path lives on a read-only mount as seen by
// this process. That is exactly what systemd's ProtectSystem= produces for
// /etc, so it tells "the unit sandbox blocks this" apart from ordinary file
// permissions. A path that does not exist is not reported.
func readOnlyMount(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false
	}
	return uint64(st.Flags)&stRdonly != 0
}
