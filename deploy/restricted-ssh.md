# Read-only CAN access to the lab boards (restricted SSH keys)

The live gateways run on daily-server as user `tgw` and read each board's bus
with `ssh <alias> candump -L <iface>`. Each board gets its **own** key, and the
board's `authorized_keys` pins that key to exactly one command, so the key can
read one bus and do nothing else: no shell, no `cansend`, no port forwarding.
This is the opposite of the fleet-wide credential in the Ziv paper.

## 1. Make one key per asset (on daily-server, as tgw)

```bash
sudo -u tgw ssh-keygen -t ed25519 -N '' -C "st-gateway A-ENG-45" \
  -f /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-ENG-45
```
Old DG Beacons (dropbear) may not accept ed25519; use `-t rsa -b 3072` for them.

## 2. Install it on the board with a forced command

Append one line to the board account's `~/.ssh/authorized_keys`
(`can0` for beacon_4 / beacon_46, `can1` for the beaglebone):

```
command="candump -L can0",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... st-gateway A-ENG-45
```

## 3. ssh config for tgw (`$ST_SECRETS/ssh_config`, installed by deploy.sh)

```
Host beacon_4
    HostName 192.168.1.45
    User delijah4
    IdentityFile /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-ENG-45
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    KexAlgorithms +diffie-hellman-group14-sha1
    HostKeyAlgorithms +ssh-rsa
    PubkeyAcceptedAlgorithms +ssh-rsa
    MACs +hmac-sha1
    Ciphers +aes128-cbc
```
Pin the host keys: `sudo -u tgw ssh-keyscan 192.168.1.45 >> .../.ssh/known_hosts`
and compare the fingerprint with the one you accepted interactively.

## 4. Verify the restriction

```bash
sudo -u tgw ssh beacon_4              # prints candump lines, nothing else
sudo -u tgw ssh beacon_4 'cansend can0 123#00'   # still only candump (forced)
sudo -u tgw ssh -N -L 9000:127.0.0.1:22 beacon_4 # refused: no port forwarding
```

## 5. Per-asset environment file (`$ST_SECRETS/<ASSET>.env`)

```
GATEWAY_SOURCE_ARGS=--source ssh --ssh-host beacon_4 --iface can0
```
Replay asset:
```
GATEWAY_SOURCE_ARGS=--source replay --replay /opt/secure-telemetry/app/tests/fixtures/s01_excerpt.log --speed 1 --loop
```
