import Foundation
import Darwin
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let worker = DispatchQueue(label: "org.softether.session")
    private var epoch = 0
    private var starting: ((Error?) -> Void)?
    private var default4 = false
    private var routeKey: [String]?
    private var active = false
    private var closing = false
    private var stops: [() -> Void] = []
    private lazy var relay = PacketRelay(flow: packetFlow) { [weak self] error in
        self?.worker.async { [weak self] in self?.finish(error) }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        worker.async {
            guard self.starting == nil, !self.active, !self.closing else {
                completionHandler(POSIXError(.EBUSY)); return
            }
            guard let cfg = options?["account"] as? Data, let json = options?["transport"] as? Data,
                  (1...1048576).contains(cfg.count), (1...65536).contains(json.count),
                  !cfg.contains(0), !json.contains(0),
                  let text = String(data: cfg, encoding: .utf8),
                  let profile = String(data: json, encoding: .utf8),
                  let archive = Bundle.main.path(forResource: "hamcore", ofType: "se2"),
                  SEIOSOpen(text, profile, archive) == 1 else {
                completionHandler(POSIXError(.EINVAL)); return
            }
            self.default4 = (options?["default4"] as? NSNumber)?.boolValue ?? false
            self.starting = completionHandler
            self.epoch += 1
            self.poll(self.epoch, deadline: .now() + 45)
        }
    }

    private func poll(_ token: Int, deadline: DispatchTime) {
        guard token == epoch else { return }
        var ip = [CChar](repeating: 0, count: 16)
        var mask = ip
        var dns = ip
        var v6 = [CChar](repeating: 0, count: 64)
        var prefix = v6
        var length: Int32 = 0
        let status = SEIOSPoll(&ip, &mask, &dns, &v6, &prefix, &length, default4 ? 1 : 0)
        let key = [String(cString: ip), String(cString: mask), String(cString: dns),
                   String(cString: v6), String(cString: prefix), String(length)]
        if let prior = routeKey, status != 1 || prior != key {
            finish(POSIXError(.ENETRESET)); return
        }
        if status < 0 || (active && status != 1) { finish(POSIXError(.ENETDOWN)); return }
        if !active && DispatchTime.now() >= deadline { finish(POSIXError(.ETIMEDOUT)); return }
        if status == 1 && starting != nil && !applying {
            let address = String(cString: ip)
            let subnet = String(cString: mask)
            var a = in_addr(), m = in_addr()
            guard inet_pton(AF_INET, address, &a) == 1, inet_pton(AF_INET, subnet, &m) == 1 else {
                finish(POSIXError(.EINVAL)); return
            }
            let bits = UInt32(bigEndian: m.s_addr)
            guard bits != 0, (~bits & (~bits &+ 1)) == 0 else {
                finish(POSIXError(.EINVAL)); return
            }
            a.s_addr &= m.s_addr
            var network = [CChar](repeating: 0, count: 16)
            guard inet_ntop(AF_INET, &a, &network, 16) != nil else {
                finish(POSIXError(.EINVAL)); return
            }
            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
            let v4 = NEIPv4Settings(addresses: [address], subnetMasks: [subnet])
            v4.includedRoutes = [NEIPv4Route(destinationAddress: String(cString: network), subnetMask: subnet)]
            if default4 {
                guard !key[2].isEmpty else { finish(POSIXError(.EINVAL)); return }
                v4.includedRoutes = [NEIPv4Route.default()]
                let resolver = NEDNSSettings(servers: [key[2]])
                resolver.matchDomains = [""]
                settings.dnsSettings = resolver
            }
            if length > 0 {
                let bits6 = NSNumber(value: length)
                let ipv6 = NEIPv6Settings(addresses: [key[3]], networkPrefixLengths: [bits6])
                ipv6.includedRoutes = [NEIPv6Route(destinationAddress: key[4], networkPrefixLength: bits6)]
                settings.ipv6Settings = ipv6
            }
            routeKey = key
            settings.ipv4Settings = v4
            settings.mtu = 1280
            applying = true
            setTunnelNetworkSettings(settings) { error in
                self.worker.async {
                    guard token == self.epoch else { return }
                    if let error = error { self.finish(error); return }
                    let fd = SEIOSAttach()
                    guard fd >= 0 else { self.finish(POSIXError(.EIO)); return }
                    self.relay.start(fd: fd)
                    self.active = true
                    self.starting?(nil)
                    self.starting = nil
                }
            }
        }
        worker.asyncAfter(deadline: .now() + (active ? 1.0 : 0.25)) {
            self.poll(token, deadline: deadline)
        }
    }

    private var applying = false
    private func finish(_ error: Error?) {
        guard !closing else { return }
        closing = true
        epoch += 1
        relay.stop {
            self.worker.async {
                SEIOSClose()
                self.starting?(error ?? POSIXError(.ECANCELED))
                self.starting = nil
                if self.active, let error = error { self.cancelTunnelWithError(error) }
                self.routeKey = nil
                self.active = false
                self.applying = false
                self.closing = false
                let callbacks = self.stops
                self.stops.removeAll()
                callbacks.forEach { $0() }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        worker.async {
            self.stops.append(completionHandler)
            self.finish(nil)
        }
    }
}
