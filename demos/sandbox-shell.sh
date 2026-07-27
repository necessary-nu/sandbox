#!/usr/bin/env bash
# Use sandbox to run /bin/sh reusing the host OS binaries (/usr), but with
# separate /tmp, /home, /var, /run, and /etc. For /etc we just inherit the
# host's resolv.conf, and set up "stub" passwd/group files.  Not sharing
# /home for example is intentional.  If you wanted to, you could design
# a sandbox-using program that shared individual parts of /home, perhaps
# public content.
#
# Another way to build on this example is to drop the `,^net` from --unshare,
# which is the only reason the host's network is still reachable here.
set -euo pipefail
(exec sandbox --bind /usr:/usr:ro \
      --dir /tmp \
      --dir /var \
      --symlink ../tmp:var/tmp \
      --proc /proc \
      --dev /dev \
      --bind /etc/resolv.conf:/etc/resolv.conf:ro \
      --symlink usr/lib:/lib \
      --symlink usr/lib64:/lib64 \
      --symlink usr/bin:/bin \
      --symlink usr/sbin:/sbin \
      --chdir / \
      --unshare all,^net \
      --die-with-parent \
      --dir /run/user/$(id -u) \
      --setenv XDG_RUNTIME_DIR "/run/user/$(id -u)" \
      --setenv PS1 "sandbox-demo$ " \
      --file 11:/etc/passwd \
      --file 12:/etc/group \
      /bin/sh) \
    11< <(getent passwd "$UID" 65534) \
    12< <(getent group "$(id -g)" 65534)
