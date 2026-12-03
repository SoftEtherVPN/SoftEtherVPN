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
listener does not start. `vpncmd localhost:992 /SERVER /CMD ListenerList`
shows the status of each listener.

The same setup with docker-compose is in `docker-compose.localbridge.yaml`:

```bash
docker compose -f docker-compose.localbridge.yaml up -d
```

### Create the bridge

Find the name of the wired adapter on the host:

```bash
ip -br link
```

Then create a Virtual Hub and bridge it to that adapter:

```
docker exec -it softether-vpn-server vpncmd localhost:992 /SERVER
VPN Server> HubCreate VPN /PASSWORD:<hub-admin-password>
VPN Server> BridgeCreate VPN /DEVICE:eth0 /TAP:no
VPN Server> BridgeList
```

`BridgeList` should report `Operating`. Replace `eth0` with the host adapter
name (`enp3s0`, `eno1`, `enx...`, ...). Do not use `docker0`, `lo` or a
`veth*` interface. `/TAP:no` makes SoftEther use the adapter directly instead
of creating a TAP device; port 992 is enabled by default and is convenient
when a web server already uses 443.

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