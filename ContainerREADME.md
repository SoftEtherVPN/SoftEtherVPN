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

### Start the container with host networking

```bash
docker run -d --name softether-vpn-server \
  --network host \
  --cap-add NET_ADMIN \
  -v softetherdata:/var/lib/softether \
  -v softetherlogs:/var/log/softether \
  softethervpn/vpnserver:latest
```

`--cap-add NET_ADMIN` is required to put the adapter into promiscuous mode.
With `--network host`, `-p` is ignored: the server binds to the host's ports
directly. If a port is already in use on the host (443 is a common one), that
listener does not start.

Docker's port filtering is gone as well: every listener SoftEther enables
binds to the host's addresses, so it is reachable wherever the host is
reachable. If the host is exposed to untrusted networks, restrict inbound TCP
443 and 992 at the host firewall, or mount an `adminip.txt` that allows only
the management sources, before the first start. Open only the ports you
intend to use; `ListenerList` (see below) shows which listeners are running.

The same setup with docker-compose is in `docker-compose.localbridge.yaml`:

```bash
docker compose -f docker-compose.localbridge.yaml up -d
```

The compose file keeps its configuration in `softether_localbridge_data`,
separate from the default compose deployment, so a bridge created for this
setup is not picked up by the other one.

### Set the server administrator password

A new container starts with an empty server administrator password. Set one
before you create the bridge. `HubCreate /PASSWORD` only sets the Virtual Hub
administrator password; it does not protect server administration. If the
server administrator password is still empty, a remote caller that can reach
an enabled listener can administer the server, including the bridge to the
physical LAN.

Open a server administration console. Use the command for the way you started
the container:

```bash
# docker run
docker exec -it softether-vpn-server vpncmd localhost:992 /SERVER

# docker compose
docker compose -f docker-compose.localbridge.yaml exec softether vpncmd localhost:992 /SERVER
```

Then set the password. `ServerPasswordSet` prompts for it, so it does not end
up in the shell history:

```
VPN Server> ServerPasswordSet
```

Keep the listeners restricted as described above while the password is empty,
and open them to the intended networks only after it is set.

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
when a web server already uses 443.

### Remove the bridge

The bridge is saved in the server configuration, and the restart policy brings
it back when the container restarts. Stopping the container does not remove
it. Before switching the container back to bridge networking or reusing the
configuration on another host, delete the bridge and confirm that it is gone:

```
VPN Server> BridgeDelete VPN /DEVICE:eth0
VPN Server> BridgeList
```

A saved bridge is resolved by interface name at startup, so on another host it
can attach to a different adapter that has the same name.

### Notes

* The adapter is put into promiscuous mode, so the Virtual Hub also sees the
  host's own Layer 2 traffic on that adapter. Use a dedicated adapter if that
  is not acceptable.
* A `macvlan` (or `ipvlan`) Docker network is not a substitute. The container
  interface only receives frames addressed to its own MAC address (and
  broadcast / multicast), so replies to the VPN clients' MAC addresses are
  dropped. The container needs to see the physical adapter itself.
* If the adapter is a Wi-Fi adapter, local bridging often fails because the
  driver does not support promiscuous mode.

## Building 

` docker build --target vpnclient -t softethevpn:latest .`