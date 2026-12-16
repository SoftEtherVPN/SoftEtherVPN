import Foundation
import Combine
import SoftEtherCore

public enum EngineMode: String, Equatable, Sendable {
    case idle
    case client
    case server
}

public enum EngineError: Error, Equatable, LocalizedError {
    case notInitialized
    case invalidArgument
    case insecureUrlScheme
    case modeConflict
    case coreFailure(code: UInt32, message: String)

    public var errorDescription: String? {
        switch self {
        case .notInitialized:
            return "SoftEther engine has not been initialized."
        case .invalidArgument:
            return "Invalid argument supplied to SoftEther engine."
        case .insecureUrlScheme:
            return "WPC calls require an https:// URL."
        case .modeConflict:
            return "Client mode and Server/Relay mode cannot run at the same time."
        case let .coreFailure(code, message):
            return "SoftEther core error (\(code)): \(message)"
        }
    }
}

public enum SoftEtherClientState: UInt32, Equatable, Sendable {
    case idle = 0
    case connecting = 1
    case connected = 2
    case configOK = 3
    case disconnecting = 4
    case error = 5
}

public struct SoftEtherClientConfig: Equatable, Sendable {
    public var host: String
    public var port: UInt16
    public var hub: String
    public var username: String
    public var password: String
    public var clientCertPem: String
    public var clientKeyPem: String
    public var serverCaPem: String
    public var verifyServerCert: Bool
    public var allowInsecureSelfSigned: Bool
    public var pinnedServerSha1: Data?
    public var useEncrypt: Bool
    public var useCompress: Bool
    public var maxConnections: UInt32
    public var disableUdpAccel: Bool
    public var enableIPv6: Bool
    public var tunFd: Int32
    public var dhcpTimeoutMs: UInt32

    public init(
        host: String,
        port: UInt16 = 443,
        hub: String,
        username: String,
        password: String = "",
        clientCertPem: String = "",
        clientKeyPem: String = "",
        serverCaPem: String = "",
        verifyServerCert: Bool = true,
        allowInsecureSelfSigned: Bool = false,
        pinnedServerSha1: Data? = nil,
        useEncrypt: Bool = true,
        useCompress: Bool = false,
        maxConnections: UInt32 = 1,
        disableUdpAccel: Bool = true,
        enableIPv6: Bool = false,
        tunFd: Int32 = -1,
        dhcpTimeoutMs: UInt32 = 15000
    ) {
        self.host = host
        self.port = port
        self.hub = hub
        self.username = username
        self.password = password
        self.clientCertPem = clientCertPem
        self.clientKeyPem = clientKeyPem
        self.serverCaPem = serverCaPem
        self.verifyServerCert = verifyServerCert
        self.allowInsecureSelfSigned = allowInsecureSelfSigned
        self.pinnedServerSha1 = pinnedServerSha1
        self.useEncrypt = useEncrypt
        self.useCompress = useCompress
        self.maxConnections = maxConnections
        self.disableUdpAccel = disableUdpAccel
        self.enableIPv6 = enableIPv6
        self.tunFd = tunFd
        self.dhcpTimeoutMs = dhcpTimeoutMs
    }
}

public struct SoftEtherClientIpConfig: Equatable, Sendable {
    public var hasIPv4: Bool
    public var ipv4Address: String
    public var ipv4Mask: String
    public var ipv4Gateway: String
    public var ipv4Dns1: String
    public var ipv4Dns2: String
    public var dhcpLeaseSec: UInt32
    public var hasIPv6: Bool
    public var ipv6Address: String
    public var ipv6Mask: String
    public var ipv6Gateway: String
    public var ipv6Dns: String
    public var mtu: UInt32
}

public struct SoftEtherClientStatus: Equatable, Sendable {
    public var state: SoftEtherClientState
    public var lastError: UInt32
    public var errorMessage: String
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var connectedSinceMs: UInt64
    public var ipConfig: SoftEtherClientIpConfig
}

public struct SoftEtherAclRule: Equatable, Sendable {
    public var active: Bool
    public var priority: UInt32
    public var discard: Bool
    public var srcCIDR: String
    public var dstCIDR: String
    public var ipProtocol: UInt8
    public var srcPortStart: UInt16
    public var srcPortEnd: UInt16
    public var dstPortStart: UInt16
    public var dstPortEnd: UInt16
    public var checkTcpState: Bool
    public var established: Bool
    public var srcUsername: String
    public var dstUsername: String
    public var note: String

    public init(
        active: Bool = true,
        priority: UInt32,
        discard: Bool,
        srcCIDR: String = "0.0.0.0/0",
        dstCIDR: String = "0.0.0.0/0",
        ipProtocol: UInt8 = 0,
        srcPortStart: UInt16 = 0,
        srcPortEnd: UInt16 = 0,
        dstPortStart: UInt16 = 0,
        dstPortEnd: UInt16 = 0,
        checkTcpState: Bool = false,
        established: Bool = false,
        srcUsername: String = "",
        dstUsername: String = "",
        note: String = ""
    ) {
        self.active = active
        self.priority = priority
        self.discard = discard
        self.srcCIDR = srcCIDR
        self.dstCIDR = dstCIDR
        self.ipProtocol = ipProtocol
        self.srcPortStart = srcPortStart
        self.srcPortEnd = srcPortEnd
        self.dstPortStart = dstPortStart
        self.dstPortEnd = dstPortEnd
        self.checkTcpState = checkTcpState
        self.established = established
        self.srcUsername = srcUsername
        self.dstUsername = dstUsername
        self.note = note
    }
}

public struct SoftEtherSecureNatConfig: Equatable, Sendable {
    public var enable: Bool
    public var virtualIP: String
    public var virtualMask: String
    public var useNat: Bool
    public var mtu: UInt32
    public var natTcpTimeoutSec: UInt32
    public var natUdpTimeoutSec: UInt32
    public var useDhcp: Bool
    public var dhcpLeaseStart: String
    public var dhcpLeaseEnd: String
    public var dhcpSubnetMask: String
    public var dhcpExpireSec: UInt32
    public var dhcpGateway: String
    public var dhcpDns1: String
    public var dhcpDns2: String
    public var dhcpDomain: String
    public var saveLog: Bool

    public init(
        enable: Bool = true,
        virtualIP: String = "192.168.30.1",
        virtualMask: String = "255.255.255.0",
        useNat: Bool = true,
        mtu: UInt32 = 1500,
        natTcpTimeoutSec: UInt32 = 1800,
        natUdpTimeoutSec: UInt32 = 60,
        useDhcp: Bool = true,
        dhcpLeaseStart: String = "192.168.30.10",
        dhcpLeaseEnd: String = "192.168.30.200",
        dhcpSubnetMask: String = "255.255.255.0",
        dhcpExpireSec: UInt32 = 7200,
        dhcpGateway: String = "192.168.30.1",
        dhcpDns1: String = "192.168.30.1",
        dhcpDns2: String = "",
        dhcpDomain: String = "",
        saveLog: Bool = false
    ) {
        self.enable = enable
        self.virtualIP = virtualIP
        self.virtualMask = virtualMask
        self.useNat = useNat
        self.mtu = mtu
        self.natTcpTimeoutSec = natTcpTimeoutSec
        self.natUdpTimeoutSec = natUdpTimeoutSec
        self.useDhcp = useDhcp
        self.dhcpLeaseStart = dhcpLeaseStart
        self.dhcpLeaseEnd = dhcpLeaseEnd
        self.dhcpSubnetMask = dhcpSubnetMask
        self.dhcpExpireSec = dhcpExpireSec
        self.dhcpGateway = dhcpGateway
        self.dhcpDns1 = dhcpDns1
        self.dhcpDns2 = dhcpDns2
        self.dhcpDomain = dhcpDomain
        self.saveLog = saveLog
    }
}

public struct SoftEtherServerStats: Equatable, Sendable {
    public var running: Bool
    public var numHubs: UInt32
    public var numSessionsTotal: UInt32
    public var numSessionsClient: UInt32
    public var numUsers: UInt32
    public var numTcpConnections: UInt32
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var uptimeMs: UInt64
    public var listenIP: String
    public var ddnsHostname: String
    public var ddnsFqdn: String
    public var ddnsIPv4: String
    public var ddnsIPv6: String
    public var ddnsErrIPv4: UInt32
    public var ddnsErrIPv6: UInt32
    public var secureNatEnabled: Bool
    public var aclCount: UInt32
}

public struct SoftEtherSessionInfo: Equatable, Sendable {
    public var name: String
    public var username: String
    public var clientIP: String
    public var hostname: String
    public var currentNumTcp: UInt32
    public var packetBytes: UInt64
    public var packetCount: UInt64
    public var createdTimeMs: UInt64
    public var lastCommTimeMs: UInt64
    public var isSecureNat: Bool
    public var isBridge: Bool
}

public struct SoftEtherWpcOptions {
    public var timeoutConnectMs: UInt32
    public var timeoutCommMs: UInt32
    public var maxRecvBytes: Int
    public var caCertPem: String?
    public var pinnedSha1Hashes: [Data]
    public var sniOverride: String?
    public var additionalHeaders: (name: String, value: String)?

    public init(
        timeoutConnectMs: UInt32 = 15000,
        timeoutCommMs: UInt32 = 15000,
        maxRecvBytes: Int = Int(SE_MAC_MAX_RECV_SIZE),
        caCertPem: String? = nil,
        pinnedSha1Hashes: [Data] = [],
        sniOverride: String? = nil,
        additionalHeaders: (name: String, value: String)? = nil
    ) {
        self.timeoutConnectMs = timeoutConnectMs
        self.timeoutCommMs = timeoutCommMs
        self.maxRecvBytes = maxRecvBytes
        self.caCertPem = caCertPem
        self.pinnedSha1Hashes = pinnedSha1Hashes
        self.sniOverride = sniOverride
        self.additionalHeaders = additionalHeaders
    }
}

public final class SoftEtherPack {
    let raw: OpaquePointer
    private let owned: Bool

    public init() {
        guard let p = SeMacPackNew() else {
            fatalError("SeMacPackNew returned NULL")
        }
        self.raw = p
        self.owned = true
    }

    init(borrowed pointer: OpaquePointer) {
        self.raw = pointer
        self.owned = false
    }

    init(takingOwnership pointer: OpaquePointer) {
        self.raw = pointer
        self.owned = true
    }

    deinit {
        if owned {
            SeMacPackFree(raw)
        }
    }

    @discardableResult
    public func addString(_ name: String, value: String) -> Bool {
        name.withCString { n in
            value.withCString { v in
                SeMacPackAddStr(raw, n, v)
            }
        }
    }

    @discardableResult
    public func addUniString(_ name: String, value: String) -> Bool {
        name.withCString { n in
            value.withCString { v in
                SeMacPackAddUniStr(raw, n, v)
            }
        }
    }

    @discardableResult
    public func addInt(_ name: String, value: UInt32) -> Bool {
        name.withCString { SeMacPackAddInt(raw, $0, value) }
    }

    @discardableResult
    public func addInt64(_ name: String, value: UInt64) -> Bool {
        name.withCString { SeMacPackAddInt64(raw, $0, value) }
    }

    @discardableResult
    public func addBool(_ name: String, value: Bool) -> Bool {
        name.withCString { SeMacPackAddBool(raw, $0, value) }
    }

    @discardableResult
    public func addData(_ name: String, value: Data) -> Bool {
        name.withCString { n in
            value.withUnsafeBytes { buf in
                SeMacPackAddData(raw, n, buf.baseAddress, buf.count)
            }
        }
    }

    public func getString(_ name: String, index: UInt32 = 0) -> String? {
        var buf = [CChar](repeating: 0, count: 8192)
        let ok = name.withCString { n in
            buf.withUnsafeMutableBufferPointer { dst in
                SeMacPackGetStrEx(raw, n, index, dst.baseAddress, dst.count)
            }
        }
        return ok ? String(cString: buf) : nil
    }

    public func getUniString(_ name: String) -> String? {
        var buf = [CChar](repeating: 0, count: 8192)
        let ok = name.withCString { n in
            buf.withUnsafeMutableBufferPointer { dst in
                SeMacPackGetUniStr(raw, n, dst.baseAddress, dst.count)
            }
        }
        return ok ? String(cString: buf) : nil
    }

    public func getInt(_ name: String) -> UInt32? {
        var val: UInt32 = 0
        let ok = name.withCString { SeMacPackGetInt(raw, $0, &val) }
        return ok ? val : nil
    }

    public func getInt64(_ name: String) -> UInt64? {
        var val: UInt64 = 0
        let ok = name.withCString { SeMacPackGetInt64(raw, $0, &val) }
        return ok ? val : nil
    }

    public func getBool(_ name: String) -> Bool? {
        var val = false
        let ok = name.withCString { SeMacPackGetBool(raw, $0, &val) }
        return ok ? val : nil
    }

    public func getData(_ name: String) -> Data? {
        let size = name.withCString { SeMacPackGetDataSize(raw, $0) }
        guard size > 0 else { return nil }
        var out = Data(count: size)
        var actual: size_t = 0
        let ok = name.withCString { n in
            out.withUnsafeMutableBytes { dst in
                SeMacPackGetData(raw, n, dst.baseAddress, size, &actual)
            }
        }
        guard ok else { return nil }
        return out.prefix(actual)
    }

    public func indexCount(_ name: String) -> UInt32 {
        name.withCString { SeMacPackGetIndexCount(raw, $0) }
    }
}

public typealias SoftEtherDdnsReqCallback = (
    _ ipv6: Bool,
    _ currentHostname: String,
    _ currentFqdn: String,
    _ reqPack: SoftEtherPack,
    _ currentUrl: String
) -> String?

public typealias SoftEtherDdnsRespCallback = (_ respPack: SoftEtherPack) -> Void

public typealias SoftEtherOpenVpnPollCallback = (
    _ packetData: Data,
    _ srcIP: String,
    _ srcPort: UInt16
) -> Data?

private final class DdnsHookBox {
    let req: SoftEtherDdnsReqCallback?
    let resp: SoftEtherDdnsRespCallback?
    init(req: SoftEtherDdnsReqCallback?, resp: SoftEtherDdnsRespCallback?) {
        self.req = req
        self.resp = resp
    }
}

private final class OpenVpnHookBox {
    let handler: SoftEtherOpenVpnPollCallback
    init(handler: @escaping SoftEtherOpenVpnPollCallback) {
        self.handler = handler
    }
}

private func seCStringFromTuple<T>(_ tuple: T) -> String {
    withUnsafePointer(to: tuple) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout<T>.size) { cPtr in
            String(cString: cPtr)
        }
    }
}

private func seCopyString<T>(_ value: String, into tuple: inout T) {
    withUnsafeMutablePointer(to: &tuple) { ptr in
        let cap = MemoryLayout<T>.size
        ptr.withMemoryRebound(to: CChar.self, capacity: cap) { dst in
            memset(dst, 0, cap)
            value.withCString { src in
                let len = min(strlen(src), cap - 1)
                if len > 0 {
                    memcpy(dst, src, len)
                }
            }
        }
    }
}

public final class SoftEtherEngine: ObservableObject, @unchecked Sendable {
    public static let shared = SoftEtherEngine()

    @Published public private(set) var activeMode: EngineMode = .idle

    private let lock = NSLock()
    private var currentModeLocked: EngineMode = .idle
    private var ddnsBoxPtr: UnsafeMutableRawPointer?
    private var ovpnBoxPtr: UnsafeMutableRawPointer?

    private init() {}

    private func currentCoreError() -> EngineError {
        var buf = [CChar](repeating: 0, count: 256)
        let code = SeMacGetLastError(&buf, buf.count)
        return .coreFailure(code: code, message: String(cString: buf))
    }

    public func initialize(configDirectory: URL) throws {
        lock.lock()
        defer { lock.unlock() }
        if SeMacIsInitialized() {
            return
        }
        let ok = configDirectory.path.withCString { SeMacInit($0) }
        guard ok else {
            throw currentCoreError()
        }
    }

    public func shutdown() {
        lock.lock()
        defer { lock.unlock() }
        SeMacClientStop()
        SeMacServerStop()
        clearHookBoxesLocked()
        if SeMacIsInitialized() {
            SeMacFree()
        }
        setModeLocked(.idle)
    }

    private func setModeLocked(_ mode: EngineMode) {
        currentModeLocked = mode
        if Thread.isMainThread {
            self.activeMode = mode
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.activeMode = mode
            }
        }
    }

    private func clearHookBoxesLocked() {
        _ = SeMacServerSetDdnsHooks(nil, nil, nil)
        _ = SeMacSetOpenVpnPollHook(nil, nil)
        if let p = ddnsBoxPtr {
            Unmanaged<DdnsHookBox>.fromOpaque(p).release()
            ddnsBoxPtr = nil
        }
        if let p = ovpnBoxPtr {
            Unmanaged<OpenVpnHookBox>.fromOpaque(p).release()
            ovpnBoxPtr = nil
        }
    }

    public func connectClient(_ config: SoftEtherClientConfig) throws {
        lock.lock()
        defer { lock.unlock() }
        guard SeMacIsInitialized() else { throw EngineError.notInitialized }
        if currentModeLocked == .server {
            throw EngineError.modeConflict
        }
        guard !config.host.isEmpty, config.port > 0, !config.hub.isEmpty else {
            throw EngineError.invalidArgument
        }
        if let pin = config.pinnedServerSha1, pin.count != Int(SE_MAC_SHA1_SIZE) {
            throw EngineError.invalidArgument
        }

        if !SeMacClientStart() {
            throw currentCoreError()
        }

        var cCfg = SeMacClientConfig()
        seCopyString(config.host, into: &cCfg.host)
        cCfg.port = config.port
        seCopyString(config.hub, into: &cCfg.hub)
        seCopyString(config.username, into: &cCfg.username)
        seCopyString(config.password, into: &cCfg.password)
        cCfg.verify_server_cert = config.verifyServerCert
        cCfg.allow_insecure_self_signed = config.allowInsecureSelfSigned
        if let pin = config.pinnedServerSha1 {
            cCfg.has_pinned_server_sha1 = true
            withUnsafeMutablePointer(to: &cCfg.pinned_server_sha1) { dst in
                pin.withUnsafeBytes { src in
                    _ = memcpy(dst, src.baseAddress!, Int(SE_MAC_SHA1_SIZE))
                }
            }
        }
        cCfg.use_encrypt = config.useEncrypt
        cCfg.use_compress = config.useCompress
        cCfg.max_connections = config.maxConnections
        cCfg.disable_udp_accel = config.disableUdpAccel
        cCfg.enable_ipv6 = config.enableIPv6
        cCfg.tun_fd = config.tunFd
        cCfg.dhcp_timeout_ms = config.dhcpTimeoutMs

        var errBuf = [CChar](repeating: 0, count: 256)
        let connectOk: Bool = config.clientCertPem.withCString { certPtr in
            config.clientKeyPem.withCString { keyPtr in
                config.serverCaPem.withCString { caPtr in
                    cCfg.client_cert_pem = config.clientCertPem.isEmpty ? nil : certPtr
                    cCfg.client_key_pem = config.clientKeyPem.isEmpty ? nil : keyPtr
                    cCfg.server_ca_pem = config.serverCaPem.isEmpty ? nil : caPtr
                    return SeMacClientConnect(&cCfg, &errBuf, errBuf.count)
                }
            }
        }
        guard connectOk else {
            let msg = String(cString: errBuf)
            let code = SeMacGetLastError(nil, 0)
            throw EngineError.coreFailure(code: code, message: msg)
        }
        setModeLocked(.client)
    }

    public func disconnectClient() {
        lock.lock()
        defer { lock.unlock() }
        SeMacClientStop()
        if currentModeLocked == .client {
            setModeLocked(.idle)
        }
    }

    @discardableResult
    public func setClientTunFd(_ fd: Int32) -> Bool {
        SeMacClientSetTunFd(fd)
    }

    public func clientStatus() throws -> SoftEtherClientStatus {
        guard SeMacIsInitialized() else { throw EngineError.notInitialized }
        var raw = SeMacClientStatus()
        guard SeMacClientGetStatus(&raw) else {
            throw currentCoreError()
        }
        let state = SoftEtherClientState(rawValue: raw.state.rawValue) ?? .idle
        let ip = SoftEtherClientIpConfig(
            hasIPv4: raw.ip_config.has_ipv4,
            ipv4Address: seCStringFromTuple(raw.ip_config.ipv4_addr),
            ipv4Mask: seCStringFromTuple(raw.ip_config.ipv4_mask),
            ipv4Gateway: seCStringFromTuple(raw.ip_config.ipv4_gateway),
            ipv4Dns1: seCStringFromTuple(raw.ip_config.ipv4_dns1),
            ipv4Dns2: seCStringFromTuple(raw.ip_config.ipv4_dns2),
            dhcpLeaseSec: raw.ip_config.dhcp_lease_sec,
            hasIPv6: raw.ip_config.has_ipv6,
            ipv6Address: seCStringFromTuple(raw.ip_config.ipv6_addr),
            ipv6Mask: seCStringFromTuple(raw.ip_config.ipv6_mask),
            ipv6Gateway: seCStringFromTuple(raw.ip_config.ipv6_gateway),
            ipv6Dns: seCStringFromTuple(raw.ip_config.ipv6_dns),
            mtu: raw.ip_config.mtu
        )
        return SoftEtherClientStatus(
            state: state,
            lastError: raw.last_error,
            errorMessage: seCStringFromTuple(raw.error_message),
            bytesSent: raw.bytes_sent,
            bytesReceived: raw.bytes_recv,
            connectedSinceMs: raw.connected_since_ms,
            ipConfig: ip
        )
    }

    public func startServer(listenIP: String = "", disableDefaultListeners: Bool = true, enableDdns: Bool = false) throws {
        lock.lock()
        defer { lock.unlock() }
        guard SeMacIsInitialized() else { throw EngineError.notInitialized }
        if currentModeLocked == .client {
            throw EngineError.modeConflict
        }
        let ok = listenIP.withCString { ptr in
            SeMacServerStart(listenIP.isEmpty ? nil : ptr, disableDefaultListeners, enableDdns)
        }
        guard ok else {
            throw currentCoreError()
        }
        setModeLocked(.server)
    }

    public func stopServer() {
        lock.lock()
        defer { lock.unlock() }
        clearHookBoxesLocked()
        SeMacServerStop()
        if currentModeLocked == .server {
            setModeLocked(.idle)
        }
    }

    public func serverCertSha1() -> Data? {
        var buf = [UInt8](repeating: 0, count: Int(SE_MAC_SHA1_SIZE))
        let ok = buf.withUnsafeMutableBufferPointer { ptr in
            SeMacServerGetServerCertSha1(ptr.baseAddress)
        }
        return ok ? Data(buf) : nil
    }

    public func ensureHub(name: String, adminPassword: String, maxSessions: UInt32 = 256, noEnum: Bool = false, online: Bool = true) throws {
        let ok = name.withCString { h in
            adminPassword.withCString { p in
                SeMacServerEnsureHub(h, p, maxSessions, noEnum, online)
            }
        }
        guard ok else { throw currentCoreError() }
    }

    public func setHubOnline(name: String, online: Bool) throws {
        let ok = name.withCString { SeMacServerSetHubOnline($0, online) }
        guard ok else { throw currentCoreError() }
    }

    public func setHubLog(hub: String, saveSecurityLog: Bool, savePacketLog: Bool) throws {
        let ok = hub.withCString { SeMacServerSetHubLog($0, saveSecurityLog, savePacketLog) }
        guard ok else { throw currentCoreError() }
    }

    public func ensureUser(hub: String, username: String, password: String) throws {
        let ok = hub.withCString { h in
            username.withCString { u in
                password.withCString { p in
                    SeMacServerEnsureUser(h, u, p)
                }
            }
        }
        guard ok else { throw currentCoreError() }
    }

    public func replaceAcls(hub: String, rules: [SoftEtherAclRule]) throws {
        var cRules = rules.map { rule -> SeMacAclRule in
            var c = SeMacAclRule()
            c.active = rule.active
            c.priority = rule.priority
            c.discard = rule.discard
            seCopyString(rule.srcCIDR, into: &c.src_cidr)
            seCopyString(rule.dstCIDR, into: &c.dst_cidr)
            c.`protocol` = rule.ipProtocol
            c.src_port_start = rule.srcPortStart
            c.src_port_end = rule.srcPortEnd
            c.dst_port_start = rule.dstPortStart
            c.dst_port_end = rule.dstPortEnd
            c.check_tcp_state = rule.checkTcpState
            c.established = rule.established
            seCopyString(rule.srcUsername, into: &c.src_username)
            seCopyString(rule.dstUsername, into: &c.dst_username)
            seCopyString(rule.note, into: &c.note)
            return c
        }
        let ok = hub.withCString { h in
            cRules.withUnsafeMutableBufferPointer { buf in
                SeMacServerReplaceAcls(h, buf.baseAddress, buf.count)
            }
        }
        guard ok else { throw currentCoreError() }
    }

    public func enableSecureNat(hub: String, config: SoftEtherSecureNatConfig) throws {
        var c = SeMacSecureNatConfig()
        c.enable = config.enable
        seCopyString(config.virtualIP, into: &c.virtual_ip)
        seCopyString(config.virtualMask, into: &c.virtual_mask)
        c.use_nat = config.useNat
        c.mtu = config.mtu
        c.nat_tcp_timeout_sec = config.natTcpTimeoutSec
        c.nat_udp_timeout_sec = config.natUdpTimeoutSec
        c.use_dhcp = config.useDhcp
        seCopyString(config.dhcpLeaseStart, into: &c.dhcp_lease_start)
        seCopyString(config.dhcpLeaseEnd, into: &c.dhcp_lease_end)
        seCopyString(config.dhcpSubnetMask, into: &c.dhcp_subnet_mask)
        c.dhcp_expire_sec = config.dhcpExpireSec
        seCopyString(config.dhcpGateway, into: &c.dhcp_gateway)
        seCopyString(config.dhcpDns1, into: &c.dhcp_dns1)
        seCopyString(config.dhcpDns2, into: &c.dhcp_dns2)
        seCopyString(config.dhcpDomain, into: &c.dhcp_domain)
        c.save_log = config.saveLog
        let ok = hub.withCString { h in
            SeMacServerEnableSecureNat(h, &c)
        }
        guard ok else { throw currentCoreError() }
    }

    public func setListener(port: UInt16, enabled: Bool) throws {
        guard SeMacServerSetListener(port, enabled) else { throw currentCoreError() }
    }

    public func setOpenVpn(enabled: Bool, enableSstp: Bool = false, udpPorts: [UInt16] = []) throws {
        let ok = udpPorts.withUnsafeBufferPointer { buf in
            SeMacServerSetOpenVpn(enabled, enableSstp, buf.baseAddress, buf.count)
        }
        guard ok else { throw currentCoreError() }
    }

    public func setIpsec(
        l2tpRaw: Bool,
        l2tpIpsec: Bool,
        etherIpIpsec: Bool = false,
        psk: String,
        defaultHub: String,
        localIkePort: UInt16 = 0,
        localNattPort: UInt16 = 0
    ) throws {
        if localIkePort > 0 || localNattPort > 0 {
            guard SeMacServerSetIpsecPorts(localIkePort, localNattPort) else {
                throw currentCoreError()
            }
        }
        let ok = psk.withCString { p in
            defaultHub.withCString { h in
                SeMacServerSetIpsec(l2tpRaw, l2tpIpsec, etherIpIpsec, p, h)
            }
        }
        guard ok else { throw currentCoreError() }
    }

    public func setDdnsEnabled(_ enabled: Bool) throws {
        guard SeMacServerSetDdnsEnabled(enabled) else { throw currentCoreError() }
    }

    public func restoreDdnsKey(_ keyData: Data) throws {
        guard keyData.count == Int(SE_MAC_SHA1_SIZE) else {
            throw EngineError.invalidArgument
        }
        let ok = keyData.withUnsafeBytes { raw in
            SeMacServerRestoreDdnsKey(raw.bindMemory(to: UInt8.self).baseAddress, keyData.count)
        }
        guard ok else { throw currentCoreError() }
    }

    public func setServerCertAndKey(certPem: String, keyPem: String) throws {
        let ok = certPem.withCString { c in
            keyPem.withCString { k in
                SeMacServerSetCertAndKey(c, k)
            }
        }
        guard ok else { throw currentCoreError() }
    }

    public func setDnsProxyVgsHostname(_ hostname: String) throws {
        let ok = hostname.withCString { SeMacServerSetDnsProxyVgsHostname($0) }
        guard ok else { throw currentCoreError() }
    }

    public func triggerDdnsUpdate() {
        SeMacServerTriggerDdns()
    }

    public func serverStats(hub: String? = nil) throws -> SoftEtherServerStats {
        var raw = SeMacServerStats()
        let ok: Bool = if let hub {
            hub.withCString { SeMacServerGetStats($0, &raw) }
        } else {
            SeMacServerGetStats(nil, &raw)
        }
        guard ok else { throw currentCoreError() }
        return SoftEtherServerStats(
            running: raw.running,
            numHubs: raw.num_hubs,
            numSessionsTotal: raw.num_sessions_total,
            numSessionsClient: raw.num_sessions_client,
            numUsers: raw.num_users,
            numTcpConnections: raw.num_tcp_connections,
            bytesSent: raw.bytes_sent,
            bytesReceived: raw.bytes_recv,
            uptimeMs: raw.uptime_ms,
            listenIP: seCStringFromTuple(raw.listen_ip),
            ddnsHostname: seCStringFromTuple(raw.ddns_hostname),
            ddnsFqdn: seCStringFromTuple(raw.ddns_fqdn),
            ddnsIPv4: seCStringFromTuple(raw.ddns_ipv4),
            ddnsIPv6: seCStringFromTuple(raw.ddns_ipv6),
            ddnsErrIPv4: raw.ddns_err_ipv4,
            ddnsErrIPv6: raw.ddns_err_ipv6,
            secureNatEnabled: raw.secure_nat_enabled,
            aclCount: raw.acl_count
        )
    }

    public func enumSessions(hub: String, capacity: Int = 128) throws -> [SoftEtherSessionInfo] {
        var buf = [SeMacSessionInfo](repeating: SeMacSessionInfo(), count: max(capacity, 1))
        var count: size_t = 0
        let ok = hub.withCString { h in
            buf.withUnsafeMutableBufferPointer { dst in
                SeMacServerEnumSessions(h, dst.baseAddress, dst.count, &count)
            }
        }
        guard ok else { throw currentCoreError() }
        return buf.prefix(count).map { item in
            SoftEtherSessionInfo(
                name: seCStringFromTuple(item.name),
                username: seCStringFromTuple(item.username),
                clientIP: seCStringFromTuple(item.client_ip),
                hostname: seCStringFromTuple(item.hostname),
                currentNumTcp: item.current_num_tcp,
                packetBytes: item.packet_bytes,
                packetCount: item.packet_count,
                createdTimeMs: item.created_time_ms,
                lastCommTimeMs: item.last_comm_time_ms,
                isSecureNat: item.is_secure_nat,
                isBridge: item.is_bridge
            )
        }
    }

    public func setDdnsHooks(reqHook: SoftEtherDdnsReqCallback?, respHook: SoftEtherDdnsRespCallback?) throws {
        lock.lock()
        defer { lock.unlock() }
        guard SeMacIsInitialized() else { throw EngineError.notInitialized }

        if let old = ddnsBoxPtr {
            _ = SeMacServerSetDdnsHooks(nil, nil, nil)
            Unmanaged<DdnsHookBox>.fromOpaque(old).release()
            ddnsBoxPtr = nil
        }

        if reqHook == nil && respHook == nil {
            return
        }

        let box = DdnsHookBox(req: reqHook, resp: respHook)
        let rawBox = Unmanaged.passRetained(box).toOpaque()
        ddnsBoxPtr = rawBox

        let cReq: SeMacDdnsReqHook = { ipv6, hostname, fqdn, reqPtr, urlBuf, urlCap, userData in
            guard let userData, let reqPtr else { return }
            let box = Unmanaged<DdnsHookBox>.fromOpaque(userData).takeUnretainedValue()
            guard let cb = box.req else { return }
            let h = hostname.map { String(cString: $0) } ?? ""
            let f = fqdn.map { String(cString: $0) } ?? ""
            let u = urlBuf.map { String(cString: $0) } ?? ""
            let pack = SoftEtherPack(borrowed: reqPtr)
            if let newUrl = cb(ipv6, h, f, pack, u), let urlBuf, urlCap > 0 {
                newUrl.withCString { src in
                    let len = min(strlen(src), urlCap - 1)
                    memcpy(urlBuf, src, len)
                    urlBuf[len] = 0
                }
            }
        }

        let cResp: SeMacDdnsRespHook = { respPtr, userData in
            guard let userData, let respPtr else { return }
            let box = Unmanaged<DdnsHookBox>.fromOpaque(userData).takeUnretainedValue()
            guard let cb = box.resp else { return }
            cb(SoftEtherPack(borrowed: respPtr))
        }

        guard SeMacServerSetDdnsHooks(cReq, cResp, rawBox) else {
            Unmanaged<DdnsHookBox>.fromOpaque(rawBox).release()
            ddnsBoxPtr = nil
            throw currentCoreError()
        }
    }

    public func setOpenVpnPollHandler(_ handler: SoftEtherOpenVpnPollCallback?) throws {
        lock.lock()
        defer { lock.unlock() }
        guard SeMacIsInitialized() else { throw EngineError.notInitialized }

        if let old = ovpnBoxPtr {
            _ = SeMacSetOpenVpnPollHook(nil, nil)
            Unmanaged<OpenVpnHookBox>.fromOpaque(old).release()
            ovpnBoxPtr = nil
        }

        guard let handler else { return }
        let box = OpenVpnHookBox(handler: handler)
        let rawBox = Unmanaged.passRetained(box).toOpaque()
        ovpnBoxPtr = rawBox

        let cHook: SeMacOpenVpnPollHook = { pktData, pktSize, srcIP, srcPort, replyBuf, replyCap, outReplySize, userData in
            guard let userData, let pktData, let replyBuf, let outReplySize else { return false }
            let box = Unmanaged<OpenVpnHookBox>.fromOpaque(userData).takeUnretainedValue()
            let data = Data(bytes: pktData, count: pktSize)
            let ipStr = srcIP.map { String(cString: $0) } ?? ""
            guard let reply = box.handler(data, ipStr, srcPort), reply.count > 0, reply.count <= replyCap else {
                outReplySize.pointee = 0
                return false
            }
            reply.withUnsafeBytes { src in
                _ = memcpy(replyBuf, src.baseAddress!, reply.count)
            }
            outReplySize.pointee = reply.count
            return true
        }

        guard SeMacSetOpenVpnPollHook(cHook, rawBox) else {
            Unmanaged<OpenVpnHookBox>.fromOpaque(rawBox).release()
            ovpnBoxPtr = nil
            throw currentCoreError()
        }
    }

    public func wpcCall(
        url: URL,
        functionName: String,
        request: SoftEtherPack,
        options: SoftEtherWpcOptions = SoftEtherWpcOptions()
    ) throws -> SoftEtherPack {
        guard SeMacIsInitialized() else { throw EngineError.notInitialized }
        guard url.scheme?.lowercased() == "https" else {
            throw EngineError.insecureUrlScheme
        }
        guard options.maxRecvBytes > 0 && options.maxRecvBytes <= Int(SE_MAC_MAX_RECV_SIZE) else {
            throw EngineError.invalidArgument
        }
        for hash in options.pinnedSha1Hashes where hash.count != Int(SE_MAC_SHA1_SIZE) {
            throw EngineError.invalidArgument
        }

        var pinBytes = Data()
        for h in options.pinnedSha1Hashes {
            pinBytes.append(h)
        }

        var errCode: UInt32 = 0
        let resultPtr: OpaquePointer? = url.absoluteString.withCString { urlCStr in
            functionName.withCString { fnCStr in
                func invokeWithCA(_ caCStr: UnsafePointer<CChar>?) -> OpaquePointer? {
                    func invokeWithSni(_ sniCStr: UnsafePointer<CChar>?) -> OpaquePointer? {
                        func invokeWithHdr(_ hName: UnsafePointer<CChar>?, _ hVal: UnsafePointer<CChar>?) -> OpaquePointer? {
                            var opts = SeMacWpcCallOptions()
                            opts.timeout_connect_ms = options.timeoutConnectMs
                            opts.timeout_comm_ms = options.timeoutCommMs
                            opts.max_recv_size = options.maxRecvBytes
                            opts.ca_cert_pem = caCStr
                            opts.sni_override = sniCStr
                            opts.additional_header_name = hName
                            opts.additional_header_value = hVal

                            if !pinBytes.isEmpty {
                                return pinBytes.withUnsafeBytes { rawPin in
                                    opts.pinned_sha1_hashes = rawPin.bindMemory(to: UInt8.self).baseAddress
                                    opts.pinned_sha1_count = options.pinnedSha1Hashes.count
                                    return SeMacWpcCall(urlCStr, fnCStr, request.raw, &opts, &errCode)
                                }
                            } else {
                                return SeMacWpcCall(urlCStr, fnCStr, request.raw, &opts, &errCode)
                            }
                        }

                        if let hdr = options.additionalHeaders {
                            return hdr.name.withCString { n in
                                hdr.value.withCString { v in invokeWithHdr(n, v) }
                            }
                        }
                        return invokeWithHdr(nil, nil)
                    }

                    if let sni = options.sniOverride {
                        return sni.withCString { invokeWithSni($0) }
                    }
                    return invokeWithSni(nil)
                }

                if let ca = options.caCertPem {
                    return ca.withCString { invokeWithCA($0) }
                }
                return invokeWithCA(nil)
            }
        }

        guard let resp = resultPtr else {
            var buf = [CChar](repeating: 0, count: 256)
            let code = SeMacGetLastError(&buf, buf.count)
            throw EngineError.coreFailure(code: errCode != 0 ? errCode : code, message: String(cString: buf))
        }
        return SoftEtherPack(takingOwnership: resp)
    }
}
