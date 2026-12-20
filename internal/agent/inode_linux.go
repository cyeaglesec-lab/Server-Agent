package agent

import (
	"os"
	"syscall"
)

func inode(f *os.File) uint64 {
	if st, err := f.Stat(); err == nil {
		return inode2(st)
	}
	return 0
}

func inode2(st os.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Ino)
	}
	return 0
}
