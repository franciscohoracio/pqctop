//go:build darwin

package capture

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"pqc-monitor/internal/model"
)

const darwinChmodBPFPlist = "/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist"

func checkPreflight() model.CapturePreflight {
	f := collectDarwinPreflightFacts()
	return evaluateDarwinPreflight(f)
}

func collectDarwinPreflightFacts() darwinPreflightFacts {
	var f darwinPreflightFacts
	f.Interfaces = eligibleInterfaceNames()

	curUser, userErr := user.Current()
	if userErr == nil && curUser != nil {
		f.Username = curUser.Username
	}
	if f.Username == "" {
		f.Username = os.Getenv("USER")
	}

	if _, err := os.Stat(darwinChmodBPFPlist); err == nil {
		f.ChmodBPFInstalled = true
	}

	accessBPFGID, accessBPFMembers, foundGroup := lookupDarwinAccessBPFGroup()
	f.AccessBPFGroupExists = foundGroup

	if fi, err := os.Stat("/dev/bpf0"); err == nil {
		f.BPFDeviceExists = true
		f.BPFMode = uint32(fi.Mode().Perm())
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			gidStr := strconv.FormatUint(uint64(st.Gid), 10)
			if foundGroup && int(st.Gid) == accessBPFGID {
				f.BPFGroupName = "access_bpf"
			} else if grp, gErr := user.LookupGroupId(gidStr); gErr == nil && grp != nil {
				f.BPFGroupName = grp.Name
			} else if st.Gid == 0 {
				f.BPFGroupName = "wheel"
			} else {
				f.BPFGroupName = gidStr
			}
		}
	}

	if foundGroup {
		// Active supplementary groups of the current running process.
		if activeGIDs, err := os.Getgroups(); err == nil {
			for _, gid := range activeGIDs {
				if gid == accessBPFGID {
					f.UserInGroupActive = true
					break
				}
			}
		}
		if os.Getegid() == accessBPFGID {
			f.UserInGroupActive = true
		}

		// Configured group membership in Directory Services / OS user DB.
		gidStr := strconv.Itoa(accessBPFGID)
		if userErr == nil && curUser != nil {
			if cfgGIDs, err := curUser.GroupIds(); err == nil {
				for _, g := range cfgGIDs {
					if g == gidStr {
						f.UserInGroupConfigured = true
						break
					}
				}
			}
		}
		if !f.UserInGroupConfigured && f.Username != "" {
			for _, m := range accessBPFMembers {
				if m == f.Username {
					f.UserInGroupConfigured = true
					break
				}
			}
		}
		if f.UserInGroupActive {
			f.UserInGroupConfigured = true
		}
	}

	// Ground-truth non-elevated open & immediate close on /dev/bpf*.
	fd, err := openAvailableBPFDevice()
	if err == nil {
		_ = unix.Close(fd)
		f.BPFOpenOK = true
	} else {
		f.BPFOpenError = err.Error()
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			f.BPFOpenPermDenied = true
		} else if errors.Is(err, syscall.EBUSY) || strings.Contains(strings.ToLower(err.Error()), "ocupados") {
			f.BPFOpenBusy = true
		}
	}

	return f
}

// lookupDarwinAccessBPFGroup resolves the access_bpf GID and member list in read-only mode.
// It uses os/user first and falls back to read-only dscl for CGO_ENABLED=0 builds where
// macOS Open Directory groups are not mirrored in /etc/group.
func lookupDarwinAccessBPFGroup() (gid int, members []string, ok bool) {
	if grp, err := user.LookupGroup("access_bpf"); err == nil && grp != nil {
		if id, parseErr := strconv.Atoi(grp.Gid); parseErr == nil {
			gid = id
			ok = true
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-read", "/Groups/access_bpf", "PrimaryGroupID", "GroupMembership").Output()
	if err != nil {
		return gid, members, ok
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PrimaryGroupID:") {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "PrimaryGroupID:"))
			if id, parseErr := strconv.Atoi(raw); parseErr == nil {
				gid = id
				ok = true
			}
		} else if strings.HasPrefix(line, "GroupMembership:") {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "GroupMembership:"))
			if raw != "" {
				members = strings.Fields(raw)
			}
		}
	}
	return gid, members, ok
}
