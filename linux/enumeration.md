# Linux Enumeration

Run these checks after getting a shell or command execution. The goal is to answer three questions quickly: who am I, what can I read, and what runs as root? Always check the obvious before running heavy scanners.

## First Commands

```bash
id
whoami
hostname
pwd
echo "$SHELL"
uname -a
cat /etc/os-release
arch
tty
sudo -n -l 2>/dev/null
```

Inspect home, root, temp, and common app directories:

```bash
ls -la / /home /root /tmp /var/tmp /opt /srv /dev/shm 2>/dev/null
ls -la ~ /home/* 2>/dev/null
find / -maxdepth 3 -iname '*flag*' 2>/dev/null
cat /flag /flag.txt /root/flag* /home/*/flag* 2>/dev/null
```

Check environment variables and shell startup files early; flags, DB URLs, API tokens, and PATH mistakes often live here:

```bash
env
cat /etc/profile /etc/bash.bashrc ~/.bashrc ~/.profile ~/.bash_history 2>/dev/null
```

If the shell feels broken (no prompt, no job control, Ctrl-C closes it), see `shell-stabilization.md`.

## Users, Groups, And Sudo

```bash
cat /etc/passwd
cat /etc/group
getent passwd | cut -d: -f1,3,7
groups
sudo -l
sudo -V
```

What to look for:

```text
users with a shell (/bin/bash, /bin/sh)
membership in sudo, adm, docker, lxd, disk, shadow, staff, wheel
NOPASSWD entries in sudo -l
sudo commands with wildcards or arguments you control
sudoedit entries with writable target files
LD_PRELOAD/LD_LIBRARY_PATH in sudo env_keep
```

Sudo details and GTFOBins exploitation are covered in `privesc.md`. If `sudo -l` requires a password you do not have, note the exact entry anyway; another user's password or a writable sudoers file may unlock it later.

## OS, Kernel, And Packages

```bash
uname -a
cat /proc/version
cat /etc/issue
cat /etc/os-release
dpkg -l 2>/dev/null | head -n 50
rpm -qa 2>/dev/null | head -n 50
```

Record the kernel version and distribution. Prefer misconfigurations (SUID, cron, capabilities, writable files) over kernel exploits; kernel exploits are version-specific, can crash the box, and are usually a last resort.

Useful local checks when internet access exists:

```bash
searchsploit linux kernel "$(uname -r)"
```

## Processes And Services

```bash
ps auxww
ps -ef --forest
cat /proc/1/cmdline | tr '\0' ' '
ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null
systemctl list-units --type=service --all 2>/dev/null
service --status-all 2>/dev/null
```

Look for:

```text
root-owned custom scripts with relative paths
processes still using deleted binaries or files
credentials passed as command-line arguments
services reachable only on 127.0.0.1
unusual high ports, UNIX sockets, or internal admin APIs
backup/monitoring jobs run by root
```

Inspect process environments and open descriptors when readable:

```bash
tr '\0' '\n' < /proc/1/environ 2>/dev/null
ls -la /proc/1/fd 2>/dev/null
cat /proc/1/maps 2>/dev/null | head
```

Any writable file or directory used by a root process is a privilege escalation candidate.

## SUID, SGID, And Capabilities

```bash
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null
find / -type f -perm -4000 -o -type f -perm -2000 2>/dev/null
getcap -r / 2>/dev/null
```

Compare SUID/SGID binaries against GTFOBins and the distribution's default package list. Check capabilities carefully; `cap_setuid`, `cap_setgid`, `cap_dac_read_search`, `cap_dac_override`, `cap_sys_admin`, `cap_sys_ptrace`, and `cap_net_raw` are all interesting.

Detailed exploitation is in `suid-sgid.md` and `capabilities.md`.

## Files, Writable Paths, And Secrets

Find world-writable files/directories and files owned by your user:

```bash
find / -writable -type d 2>/dev/null | grep -Ev '^/(proc|sys|dev)' | head -n 100
find / -perm -0002 -type f 2>/dev/null | grep -Ev '^/(proc|sys|dev)' | head -n 100
find / -writable -type f 2>/dev/null | grep -Ev '^/(proc|sys|dev)' | head -n 100
```

Look for secrets and backup files:

```bash
find / -name '*.bak' -o -name '*.old' -o -name '*.conf' -o -name '*.sql' -o -name '*.db' 2>/dev/null | head -n 100
find / -name '.env' -o -name '*.env' 2>/dev/null | head -n 50
find / -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name 'authorized_keys' 2>/dev/null
grep -RIn --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev \
  -E 'password|secret|flag|token|api_key|passwd' /etc /opt /var/www /home 2>/dev/null | head -n 100
```

Also read readable source code for the web app or challenge binary. Source often reveals the intended privesc path, a hardcoded credential, or a command executed as root.

## Cron, Timers, And Scheduled Jobs

```bash
crontab -l 2>/dev/null
ls -la /etc/cron* /var/spool/cron* /var/spool/cron/crontabs 2>/dev/null
cat /etc/crontab /etc/cron.d/* 2>/dev/null
systemctl list-timers --all 2>/dev/null
ls -la /etc/systemd/system /lib/systemd/system 2>/dev/null | head -n 100
```

Look for scripts in `/etc/cron.*`, `/opt`, `/usr/local/bin`, or home directories that are writable by you. A cron job running a writable script as root is a direct escalation. If no cron files are visible but something periodically changes, run `pspy` to watch processes without root.

Full techniques: `cron.md`.

## Network And Internal Services

```bash
ip addr 2>/dev/null || ifconfig 2>/dev/null
ip route 2>/dev/null || route -n 2>/dev/null
cat /etc/hosts
cat /etc/resolv.conf
ss -tulpn 2>/dev/null
```

Probe localhost-only services. An admin panel, database, debug server, or Docker API bound to `127.0.0.1` may be accessible from the compromised shell:

```bash
for p in 80 443 3000 5000 8000 8080 8081 9000 2375 2376; do
  curl -s -m 1 -o /dev/null -w "$p %{http_code}\n" "http://127.0.0.1:$p/" 2>/dev/null
done
```

Check cloud metadata only when the target is a cloud VM or container and the challenge hints at it (see Cloud → Metadata / IMDS). Common addresses:

```text
169.254.169.254
fd00:ec2::254
metadata.google.internal
```

## Container Checks

```bash
ls -la /.dockerenv /run/.containerenv 2>/dev/null
cat /proc/1/cgroup
cat /proc/self/status | grep -E 'Cap|Seccomp|NoNewPrivs'
capsh --print 2>/dev/null
mount | head -n 50
env | grep -iE 'docker|kube|container'
```

Quick container escape signals:

```text
/var/run/docker.sock accessible
privileged container (cap_sys_admin, all caps, no seccomp)
host PID namespace visible in ps
host root filesystem mounted or /proc/1/root accessible
Kubernetes service account token mounted
writable /proc/sys/kernel/core_pattern or similar host-bound paths
```

Detailed techniques are in `container-escape.md`.

## Automated Tools

Use automation to avoid missing something, but verify findings manually.

```bash
# LinPEAS
curl -L https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -o /tmp/linpeas.sh
chmod +x /tmp/linpeas.sh
/tmp/linpeas.sh

# pspy: watch processes without root
curl -L https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64 -o /tmp/pspy64
chmod +x /tmp/pspy64
/tmp/pspy64
```

Other tools:

```text
LinEnum, linux-smart-enumeration (lse), linux-exploit-suggester
GTFOBins for SUID/sudo/capability exploitation
traitor for automated Linux privesc checks
```

If the target has no internet access, upload static binaries or run manual checks. Check architecture (`uname -m`) before uploading.

## Quick Wins Checklist

1. `id`, `sudo -l`, `env`, readable flag paths, home directories.
2. SUID/SGID files and `getcap -r /`; match against GTFOBins.
3. `/etc/crontab`, user crontabs, `/etc/cron.*`, systemd timers, `pspy`.
4. World-writable scripts/configs used by root processes or PATH entries.
5. Readable backups, `.env`, SSH keys, history files, source code, database dumps.
6. Localhost-only services and their versions or credentials.
7. Container markers: privileged caps, docker socket, host mounts, Kubernetes tokens.
8. Kernel/OS version only if no misconfiguration path worked.

## References

- [GTFOBins](https://gtfobins.github.io/)
- [HackTricks: Linux Privilege Escalation](https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/index.html)
- [PayloadsAllTheThings: Linux Privilege Escalation](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Linux%20Privilege%20Escalation)
- [PEASS-ng / LinPEAS](https://github.com/peass-ng/PEASS-ng)
- [pspy](https://github.com/DominicBreuker/pspy)
- [OWASP: Linux Privilege Escalation](https://owasp.org/www-community/attacks/Privilege_escalation)
