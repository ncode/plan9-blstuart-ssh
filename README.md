# Plan 9 BLSTUART SSH

This is a Git mirror of BLSTUART's Plan 9 SSHv2 contrib source, with the
patches needed for the Facts Plan 9 lab guest.

Original source:

- `http://9p.io/sources/contrib/blstuart/ssh/`
- Manual: `https://man.cat-v.org/plan_9/1/ssh2`

No license file was present in the copied contrib source, so this repository
does not add one.

## Changes In This Fork

- Builds on the current 9front lab image.
- Installs only the server pieces used by Facts lab: `sshtun` and
  `aux/sshsession`.
- Uses `aux/sshsession -t` without trying to consume a missing capability or
  install a new namespace.
- Adds OpenSSH-compatible `exit-status` reporting.
- Sends `exit-status` and channel close in order through `exit-status-close`.
- Adds enough modern SSHv2 algorithms for stock OpenSSH RSA-key login:
  `diffie-hellman-group14-sha256`, `rsa-sha2-512`, `rsa-sha2-256`,
  `aes128-ctr`, `aes256-ctr`, `hmac-sha2-256`, and RFC 8308
  `server-sig-algs`.
- Keeps legacy Plan 9-compatible algorithms available for regression tests.
- Keeps a standalone `mkfile` that builds from a clean directory with `mk all`.

## Build On Plan 9

Copy this repository into a clean Plan 9 directory such as `/usr/glenda/ssh`.
Do not build from a damaged `/sys/src/cmd/ssh` tree.

```rc
cd /usr/glenda/ssh
echo -n amd64 >/env/objtype
echo -n amd64 >/env/cputype
mk all
mk install
```

`mk install` copies:

```text
/amd64/bin/sshtun
/amd64/bin/aux/sshsession
/amd64/bin/sshsession
```

It intentionally does not install the contrib `ssh` client over the system
client.

## Start The Server

Load a host key, load at least one verifier key into factotum, start `sshtun`,
mount it under `/net`, then run `aux/sshsession` under `listen1`.

```rc
bind -b '#I' /net
ip/ipconfig ether /net/ether0

slay sshtun | rc
slay listen1 | rc
slay sshsession | rc

cd /usr/glenda
if(! test -e rsakey) auth/rsagen -b 2048 >rsakey
chmod 600 rsakey

# Example verifier key format:
# key proto=rsa role=verify service=ssh user=glenda size=2048 ek=10001 n=...
cat /usr/glenda/lib/facts_lab_rsa.p9key >/mnt/factotum/ctl

cputype=amd64 objtype=amd64 user=glenda sshtun -s sshtun >/tmp/sshtun.log >[2=1] &
sleep 1
mount -b /srv/sshtun /net
cputype=amd64 objtype=amd64 user=glenda aux/listen1 -t ssh!*!22 aux/sshsession -t >/tmp/sshsession-22.log >[2=1] &
```

## OpenSSH Client

With the current fork, stock OpenSSH can log in with the lab RSA key:

```sh
ssh -i ~/.ssh/facts_lab_rsa glenda@PLAN9_IP
```

For legacy regression testing, force the old algorithm set explicitly:

```sh
ssh \
  -i ~/.ssh/facts_lab_rsa \
  -o HostkeyAlgorithms=ssh-rsa \
  -o PubkeyAcceptedAlgorithms=ssh-rsa \
  -o KexAlgorithms=diffie-hellman-group14-sha1 \
  -o Ciphers=aes128-cbc \
  -o MACs=hmac-sha1 \
  glenda@PLAN9_IP
```

## Facts Lab Rebuild Notes

From `nlab`, stage this repo for the Plan 9 guest:

```sh
mkdir -p /var/lib/facts-vms/autoinstall/blstuart-ssh-src
git clone https://github.com/ncode/plan9-blstuart-ssh.git \
  /var/lib/facts-vms/autoinstall/blstuart-ssh-src/ssh
tar -C /var/lib/facts-vms/autoinstall/blstuart-ssh-src \
  -cf /var/lib/facts-vms/autoinstall/blstuart-ssh-src.tar ssh
```

Inside Plan 9, fetch and build:

```rc
cd /usr/glenda
hget http://192.168.122.1/blstuart-ssh-src.tar >/tmp/blstuart-ssh-src.tar
tar xf /tmp/blstuart-ssh-src.tar
cd /usr/glenda/ssh
echo -n amd64 >/env/objtype
echo -n amd64 >/env/cputype
mk all
mk install
```

If SSH is broken, run the Plan 9 commands through `virsh console facts-plan9`
or use `examples/plan9-ensure-ssh.expect` from `nlab`.

## Verification

Expected checks from `nlab`:

```sh
ip=192.168.122.163
ssh -i /root/.ssh/facts_lab_rsa \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  glenda@$ip 'echo stock-ok'

ssh -tt -i /root/.ssh/facts_lab_rsa \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  glenda@$ip
```

The interactive command should land at a Plan 9 prompt such as `cpu%`.

The legacy path should also remain available:

```sh
ssh -i /root/.ssh/facts_lab_rsa \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o HostkeyAlgorithms=ssh-rsa \
  -o PubkeyAcceptedAlgorithms=ssh-rsa \
  -o KexAlgorithms=diffie-hellman-group14-sha1 \
  -o Ciphers=aes128-cbc \
  -o MACs=hmac-sha1 \
  glenda@$ip 'echo legacy-ok'
```

Exit status propagation should also work:

```sh
ssh -i /root/.ssh/facts_lab_rsa \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  glenda@$ip 'exit 7'
echo $?
```

The final command should print `7`.
