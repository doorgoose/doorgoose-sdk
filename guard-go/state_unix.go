//go:build !windows

package guardgo

import "syscall"

const openNoFollowFlag = syscall.O_NOFOLLOW
