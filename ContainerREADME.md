# SoftetherVPN Container images

This container is designed to be as small as possible and host a SoftEther VPN Server, Bridge or Client.
It´s based on Alpine so resulting Image is kept as small as 15MB!

## working

* OpenVPN
* L2tp
* SSL 
* SecureNAT
* Wireguard (not with the "stable" tag)



## Available Tags


|Image|Description|
|---|---|
|softethervpn/vpnserver:stable|Latest stable release from https://github.com/SoftEtherVPN/SoftEtherVPN_Stable|
|softethervpn/vpnserver:v4.39-9772-beta|Tagged build|
|softethervpn/vpnserver:latest|Latest commits from https://github.com/SoftEtherVPN/SoftEtherVPN|


You should always specify your wanted version like `softethervpn/vpnserver:5.02.5180`

## Usage docker run

This will keep your config and Logfiles in the docker volume `softetherdata`

`docker run -d --rm --name softether-vpn-server -v softetherdata:/var/lib/softether -v softetherlogs:/var/log/softether -p 443:443/tcp -p 992:992/tcp -p 1194:1194/udp -p 5555:5555/tcp -p 500:500/udp -p 4500:4500/udp -p 1701:1701/udp --cap-add NET_ADMIN softethervpn/vpnserver:stable`

## Port requirements

As there are different operating modes for SoftetherVPN there is a variety of ports that might or might not be needed.
For operation with Softether Clients at least 443, 992 or 5555 is needed.
See https://www.softether.org/4-docs/1-manual/1/1.6 for reference on the Softether ports.
Others are commented out in the docker-compose example.

## Usage docker-compose

The same command can be achieved by docker-compose, the docker compose file is in the repository.
You can specify the respective docker-compose.yaml like so: 

`docker-compose -f docker-compose.vpnclient.yaml up -d`

By default the docker-compose.yaml is used: 

```
version: '3'

services:
  softether:
    image: softethervpn/vpnserver:latest
    cap_add:
      - NET_ADMIN
    restart: always
    ports:
      #- 53:53         #DNS tunneling
      - 443:443         #Management and HTTPS tunneling
      #- 992:992         #HTTPS tunneling
      #- 1194:1194/udp #OpenVPN 
      #- 5555:5555       #HTTPS tunneling
      #- 500:500/udp   #IPsec/L2TP
      #- 4500:4500/udp #IPsec/L2TP
      #- 1701:1701/udp #IPsec/L2TP
    volumes:
      - "/etc/localtime:/etc/localtime:ro"
      - "/etc/timezone:/etc/timezone:ro"
      - "./softether_data:/var/lib/softether"
      - "./softether_log:/var/log/softether"
      # - "./adminip.txt:/var/lib/softether/adminip.txt:ro"
```

### Use vpncmd

With newer releases vpncmd is directly in the container so you can use it to configure vpn. You can can run it once the container is running :

`docker exec -it softether-vpn-server vpncmd localhost`
example to configure a vpnclient

```
docker exec -it softether-vpn-server vpncmd localhost /client

VPN Client> AccountSet homevpn /SERVER:192.168.1.1:443 /HUB:VPN
VPN Client> AccountPasswordSet homevpn /PASSWORD:verysecurepassword /TYPE:standard
VPN Client> AccountConnect homevpn

#Automatically connect once container starts
VPN Client> AccountStartupSet homevpn

#Checking State
VPN Client> AccountStatusGet homevpn

```

## Local bridge (Layer 2)

A Virtual Hub can be bridged directly to a physical Ethernet adapter on the
host, so that VPN clients can use the LAN directly and appear as
ordinary devices on it. The container needs access to the host's physical
adapter, which Docker's default bridge network does not provide; run the
container with host networking.

> **Note** This works on a Linux host. Docker Desktop for macOS and Windows
> runs the engine in a VM, so `--network host` does not expose the host's
> physical adapter.

### Prepare the host

This host-networked setup shares the host's ports and firewall. It is an
alternative to the default Compose deployment, not a second server to run
alongside it with the same listeners. The default `docker-compose.yaml`
publishes TCP 443 and 992. Stop that deployment using its original Compose
project settings, and ensure TCP 992 is free before using the commands below;
`vpncmd localhost:992` must reach this server, not another SoftEther instance.
Before startup, check the port on the host:

```bash
sudo ss -ltnp 'sport = :992'
```

There should be no listener. If the port is occupied, stop the conflicting
service and check again; do not continue with `vpncmd localhost:992`. Start
only this deployment, then repeat the `ss` check. The `vpnserver` PID shown by
`ss` must match the process listed by `docker top` for this container:

```bash
# docker run
docker top softether-localbridge

# docker compose
docker compose -p softether-localbridge \
  -f docker-compose.localbridge.yaml top softether
```

If the port is not owned by this deployment, do not run `vpncmd`. `docker exec`
and Compose `exec` choose where `vpncmd` runs; they do not isolate its
connection to `localhost:992`.

Before starting or restarting the server, ensure a persistent host-firewall
policy denies inbound traffic by default, for both TCP and UDP. Load it before
Docker starts, including at host boot. Allow loopback traffic in both
directions on `lo` (`127.0.0.1` and `::1`) so `vpncmd localhost:992` works;
keep TCP 992 and all other SoftEther listeners blocked on external interfaces
through the password setup and verification below. Preserve unrelated host
services with explicit firewall rules. SoftEther loads listener settings from
its saved configuration. An existing data directory can contain additional
ports beyond the defaults. A fresh server listens on TCP 443, 992, 1194 and
5555, and uses UDP on those ports too. Do not treat that list as a complete
firewall allowlist. `adminip.txt` limits which sources may administer the
server, but it does not block network access to listeners.

The loopback exception is shared by all processes on the host, not just
`vpncmd`. Perform bootstrap only on a trusted host with no untrusted local
workloads; the host firewall does not isolate local processes from this admin
listener.

For manual start and restart commands, gate execution on the firewall service
being active. The examples below use systemd with nftables; replace that check
with the equivalent for your firewall manager, and verify that its loaded
rules have the policy above.

### Start the container with host networking

```bash
systemctl is-active --quiet nftables.service && \
docker run -d --name softether-localbridge \
  --network host \
  --cap-add NET_ADMIN \
  -v softether-localbridge-data:/var/lib/softether \
  -v softether-localbridge-logs:/var/log/softether \
  softethervpn/vpnserver:latest
```

`--cap-add NET_ADMIN` is required to put the adapter into promiscuous mode.
With `--network host`, `-p` is ignored: listeners bind directly to the host's
ports. If a port is already in use on the host (443 is a common one), that
listener does not start. The named volumes above are specific to this local
bridge setup; do not replace them with volumes from another deployment unless
you have reviewed that server's saved settings.

The same setup with docker-compose is in `docker-compose.localbridge.yaml`:

```bash
systemctl is-active --quiet nftables.service && \
docker compose -p softether-localbridge \
  -f docker-compose.localbridge.yaml up -d
```

The explicit `-p` value prevents `COMPOSE_PROJECT_NAME` from selecting the
default Compose project. The file also declares this project name as a
fallback and stores configuration in `softether_localbridge_data`, separate
from the default deployment. This separates Compose resources, but does not
isolate host ports; do not run both deployments with overlapping listeners.
The Compose service has `restart: "no"` so Docker will not automatically revive
it after a daemon or host reboot. Confirm the firewall is active before
starting it again. Any external auto-start unit must wait for the firewall and
verify that its policy is loaded before starting this service. On systemd
hosts, make the unit that starts Compose require and run after the host's
firewall unit. For an nftables-managed host, for example, add this to that
unit:

```ini
[Unit]
Requires=nftables.service
After=nftables.service
```

Use the actual firewall unit name on your host, and verify that its loaded
rules deny remote access to SoftEther listeners before starting the container.

### Set the server administrator password

A fresh server configuration starts with an empty server administrator
password. Set one before you create the bridge. `HubCreate /PASSWORD` only sets
the Virtual Hub administrator password; it does not protect server
administration. If the server administrator password is still empty, a remote
caller that can reach an enabled listener can administer the server, including
the bridge to the physical LAN.

Only after confirming that TCP 992 is free and is now served by this
deployment, open a server administration console. Use the command for the way
you started the container:

```bash
# docker run
docker exec -it softether-localbridge vpncmd localhost:992 /SERVER

# docker compose
docker compose -p softether-localbridge \
  -f docker-compose.localbridge.yaml exec softether \
  vpncmd localhost:992 /SERVER
```

Then set the password. `ServerPasswordSet` prompts for it, so it does not end
up in the shell history:

```
VPN Server> ServerPasswordSet
```

The password change is live state until the server saves its configuration.
Keep the host firewall in default-deny mode and cleanly restart the container.
After the restart, repeat the TCP 992 ownership check from “Prepare the host”;
do not reconnect if the PID no longer belongs to this container. Start a fresh
`vpncmd` session. It must prompt for the server password; enter the new
non-empty password. If the console opens without prompting, treat that as a
failed password save and keep the firewall closed. `vpncmd` attempts an empty
password before prompting, so a prompt is part of this check.

```bash
# docker run
systemctl is-active --quiet nftables.service && \
  docker restart --timeout 30 softether-localbridge

# docker compose
systemctl is-active --quiet nftables.service && \
  docker compose -p softether-localbridge \
  -f docker-compose.localbridge.yaml restart --timeout 30 softether
```

After reconnecting, run `ListenerList` and review the active listeners. If the
new password is not accepted or the expected server/listeners are not present,
keep inbound access blocked and resolve the configuration before proceeding.
Only after the password works following this restart should you change the
firewall to allow the specific ports and protocols needed by your VPN clients.
Do not allow every port merely because it appears in the default listener
list; existing configurations may have additional listeners.

### Create the bridge

Find the name of the wired adapter on the host:

```bash
ip -br link
```

In the same console, create a Virtual Hub and bridge it to that adapter:

```
VPN Server> HubCreate VPN /PASSWORD:<hub-admin-password>
VPN Server> BridgeCreate VPN /DEVICE:eth0 /TAP:no
VPN Server> BridgeList
```

`BridgeList` should report `Operating`. Replace `eth0` with the host adapter
name (`enp3s0`, `eno1`, `enx...`, ...). Do not use `docker0`, `lo` or a
`veth*` interface. `/TAP:no` makes SoftEther use the adapter directly instead
of creating a TAP device; port 992 is enabled by default and is convenient
when a web server already uses 443, as long as TCP 992 is free and belongs to
this server as described above.

### Remove the bridge

The bridge is saved in the server configuration; stopping the container does
not remove it. A normal shutdown saves configuration, but an interrupted
shutdown can leave the old bridge on disk. The Compose example disables
automatic restart, and the `docker run` command has no restart policy. For a
Compose container created with an older restart policy, disable it before
rollback:

```bash
docker update --restart=no "$(docker compose -p softether-localbridge \
  -f docker-compose.localbridge.yaml ps -q softether)"
```

Also disable any external auto-start unit. Before removing the bridge or
restarting for verification, physically disconnect the bridged adapter and
keep it disconnected; an administratively disabled link may come back during
host boot. If you cannot keep the physical path isolated, inspect the saved
configuration offline instead of restarting the server with that adapter
connected. If the adapter is also your host's management connection, arrange
console or out-of-band access before disconnecting it.

With the adapter isolated, delete the bridge:

```
VPN Server> BridgeDelete VPN /DEVICE:eth0
VPN Server> BridgeList
```

`BridgeList` reports live state, not whether the deletion has been saved.
While the adapter remains physically disconnected and the firewall is active,
use the guarded restart command above. Repeat the TCP 992 ownership check from
“Prepare the host” before running `BridgeList`; do not trust a result from
another server. There must be no bridge entry. An entry marked `Not Operating`
is still a saved bridge. If any entry reappears, or if shutdown was interrupted
and the saved configuration cannot be verified, stop the container, keep the
adapter disconnected, and keep the data directory out of service until its
saved state has been checked and corrected.

With the container stopped, back up the data directory and inspect the main
configuration and recovery files using a SoftEther-compatible configuration
reader. For `docker run`, they are in the `softether-localbridge-data` volume
under `/var/lib/softether/`: `vpn_server.config`, `vpn_server.config.new`, and
`vpn_server.config.log`. For Compose, they are in
`./softether_localbridge_data/` with the same filenames. `CfgReadW` uses
`.new` if present; otherwise a valid `.log` can take precedence over the main
file. Because `.new` may be consumed during startup, ensure every candidate
that could be selected on this or a later startup is consistent and contains
no bridge entry. Do not delete or rename recovery files blindly; if you cannot
determine or resolve the selected configuration, keep the container stopped
and the adapter disconnected.
Do not move unverified data to another host: a saved bridge is resolved by
interface name at startup and could attach to a different adapter with the
same name.

### Notes

* The adapter is put into promiscuous mode, so the Virtual Hub also sees the
  host's own Layer 2 traffic on that adapter. Use a dedicated adapter if that
  is not acceptable.
* Host networking and `NET_ADMIN` give the server process network-administration
  capability in the host network namespace; it is not scoped to the selected
  adapter. The host firewall limits remote traffic, but does not contain a
  compromised server process. Use this profile only on a trusted host with a
  trusted image and operator.
* A `macvlan` (or `ipvlan`) Docker network is not a substitute. The container
  interface only receives frames addressed to its own MAC address (and
  broadcast / multicast), so replies to the VPN clients' MAC addresses are
  dropped. The container needs to see the physical adapter itself.
* If the adapter is a Wi-Fi adapter, local bridging often fails because the
  driver does not support promiscuous mode.

## Building 

` docker build --target vpnclient -t softethevpn:latest .`
