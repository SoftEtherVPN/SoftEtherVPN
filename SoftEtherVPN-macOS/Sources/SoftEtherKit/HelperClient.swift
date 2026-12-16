import Foundation
import SoftEtherCore

public enum HelperError: Error, Equatable, LocalizedError {
    case invalidArgument
    case socketConnectionFailed(errno: Int32)
    case ipcProtocolError
    case helperReturnedError(status: UInt32)
    case missingUtunFd
    case authorizationCancelledOrFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidArgument:
            return "Invalid helper IPC arguments."
        case let .socketConnectionFailed(err):
            return "Could not connect to privileged helper socket (errno=\(err): \(String(cString: strerror(err))))."
        case .ipcProtocolError:
            return "Helper IPC framing error."
        case let .helperReturnedError(status):
            return "Privileged helper rejected request with status \(status)."
        case .missingUtunFd:
            return "Helper did not return a utun file descriptor."
        case let .authorizationCancelledOrFailed(msg):
            return "Privileged helper installation failed: \(msg)"
        }
    }
}

public final class HelperClient: @unchecked Sendable {
    public let socketPath: String

    public init(socketPath: String = SE_HELPER_DEFAULT_SOCKET_PATH) {
        self.socketPath = socketPath
    }

    public func isAvailable() -> Bool {
        (try? ping()) != nil
    }

    public func ping() throws {
        var hdr = SeHelperMessageHeader()
        hdr.magic = SE_HELPER_IPC_MAGIC
        hdr.version = UInt16(SE_HELPER_IPC_VERSION)
        hdr.cmd = UInt16(SE_HELPER_CMD_PING.rawValue)
        hdr.payload_len = 0

        _ = try sendRequest(&hdr, payload: nil)
    }

    public func openUtun() throws -> (fd: Int32, ifname: String) {
        var hdr = SeHelperMessageHeader()
        hdr.magic = SE_HELPER_IPC_MAGIC
        hdr.version = UInt16(SE_HELPER_IPC_VERSION)
        hdr.cmd = UInt16(SE_HELPER_CMD_OPEN_UTUN.rawValue)
        hdr.payload_len = 0

        let (respData, fd) = try sendRequest(&hdr, payload: nil)
        guard fd >= 0, respData.count >= MemoryLayout<SeHelperOpenUtunResponse>.size else {
            if fd >= 0 { close(fd) }
            throw HelperError.missingUtunFd
        }

        let ifname = respData.withUnsafeBytes { rawPtr -> String in
            let resp = rawPtr.load(as: SeHelperOpenUtunResponse.self)
            return withUnsafePointer(to: resp.ifname) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: 16) { String(cString: $0) }
            }
        }
        return (fd, ifname)
    }

    public func applyRoutes(
        ifname: String,
        localIPv4: String,
        netmaskIPv4: String,
        gatewayIPv4: String,
        vpnServerIPv4: String,
        dns1IPv4: String = "",
        dns2IPv4: String = "",
        mtu: UInt32 = 1500,
        setDefaultRoute: Bool = true,
        hasIPv6: Bool = false,
        localIPv6: String = "",
        ipv6PrefixLen: UInt8 = 64,
        gatewayIPv6: String = "",
        dnsIPv6: String = ""
    ) throws {
        var cfg = SeHelperRouteConfig()
        copyField(ifname, into: &cfg.ifname)
        copyField(localIPv4, into: &cfg.local_ipv4)
        copyField(netmaskIPv4, into: &cfg.netmask_ipv4)
        copyField(gatewayIPv4, into: &cfg.gateway_ipv4)
        copyField(vpnServerIPv4, into: &cfg.vpn_server_ipv4)
        copyField(dns1IPv4, into: &cfg.dns1_ipv4)
        copyField(dns2IPv4, into: &cfg.dns2_ipv4)
        cfg.mtu = mtu
        cfg.set_default_route = setDefaultRoute ? 1 : 0
        cfg.has_ipv6 = hasIPv6 ? 1 : 0
        cfg.ipv6_prefix_len = ipv6PrefixLen
        copyField(localIPv6, into: &cfg.local_ipv6)
        copyField(gatewayIPv6, into: &cfg.gateway_ipv6)
        copyField(dnsIPv6, into: &cfg.dns_ipv6)

        guard SeHelperValidateIpRoute(&cfg) else {
            throw HelperError.invalidArgument
        }

        var hdr = SeHelperMessageHeader()
        hdr.magic = SE_HELPER_IPC_MAGIC
        hdr.version = UInt16(SE_HELPER_IPC_VERSION)
        hdr.cmd = UInt16(SE_HELPER_CMD_APPLY_ROUTES.rawValue)
        hdr.payload_len = UInt32(MemoryLayout<SeHelperRouteConfig>.size)

        let payload = withUnsafeBytes(of: cfg) { Data($0) }
        _ = try sendRequest(&hdr, payload: payload)
    }

    public func clearRoutes() throws {
        var hdr = SeHelperMessageHeader()
        hdr.magic = SE_HELPER_IPC_MAGIC
        hdr.version = UInt16(SE_HELPER_IPC_VERSION)
        hdr.cmd = UInt16(SE_HELPER_CMD_CLEAR_ROUTES.rawValue)
        hdr.payload_len = 0
        _ = try sendRequest(&hdr, payload: nil)
    }

    public func enablePortForward(
        extIfname: String = "",
        enableTcp443: Bool,
        localTcpPort: UInt16,
        enableIpsecUdp: Bool,
        localIkePort: UInt16,
        localNattPort: UInt16
    ) throws {
        var req = SeHelperPortForwardRequest()
        copyField(extIfname, into: &req.ext_ifname)
        req.enable_tcp_443 = enableTcp443 ? 1 : 0
        req.enable_ipsec_udp = enableIpsecUdp ? 1 : 0
        req.local_tcp_port = localTcpPort
        req.local_ike_port = localIkePort
        req.local_natt_port = localNattPort

        guard SeHelperValidatePortForward(&req) else {
            throw HelperError.invalidArgument
        }

        var hdr = SeHelperMessageHeader()
        hdr.magic = SE_HELPER_IPC_MAGIC
        hdr.version = UInt16(SE_HELPER_IPC_VERSION)
        hdr.cmd = UInt16(SE_HELPER_CMD_ENABLE_PORT_FWD.rawValue)
        hdr.payload_len = UInt32(MemoryLayout<SeHelperPortForwardRequest>.size)

        let payload = withUnsafeBytes(of: req) { Data($0) }
        _ = try sendRequest(&hdr, payload: payload)
    }

    public func disablePortForward() throws {
        var hdr = SeHelperMessageHeader()
        hdr.magic = SE_HELPER_IPC_MAGIC
        hdr.version = UInt16(SE_HELPER_IPC_VERSION)
        hdr.cmd = UInt16(SE_HELPER_CMD_DISABLE_PORT_FWD.rawValue)
        hdr.payload_len = 0
        _ = try sendRequest(&hdr, payload: nil)
    }

    /// Prompts macOS administrator authorization interactively ONLY when triggered explicitly by the user.
    public func installHelperInteractively(helperBinaryPath: String, plistPath: String) throws {
        guard FileManager.default.isExecutableFile(atPath: helperBinaryPath),
              FileManager.default.fileExists(atPath: plistPath) else {
            throw HelperError.invalidArgument
        }

        let quotedBin = shellSingleQuote(helperBinaryPath)
        let quotedPlist = shellSingleQuote(plistPath)
        let shellCmd = [
            "/usr/bin/install -d -m 0755 -o root -g wheel /Library/PrivilegedHelperTools",
            "/usr/bin/install -m 0755 -o root -g wheel \(quotedBin) /Library/PrivilegedHelperTools/org.softether.macos.helper",
            "/usr/bin/install -m 0644 -o root -g wheel \(quotedPlist) /Library/LaunchDaemons/org.softether.macos.helper.plist",
            "/bin/launchctl bootout system/org.softether.macos.helper >/dev/null 2>&1 || true",
            "/bin/launchctl bootstrap system /Library/LaunchDaemons/org.softether.macos.helper.plist"
        ].joined(separator: " && ")

        let escapedForAppleScript = shellCmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"\(escapedForAppleScript)\" with administrator privileges"

        guard let script = NSAppleScript(source: source) else {
            throw HelperError.authorizationCancelledOrFailed("Unable to initialize AppleScript.")
        }
        var errDict: NSDictionary?
        _ = script.executeAndReturnError(&errDict)
        if let errDict {
            let msg = (errDict[NSAppleScript.errorMessage] as? String) ?? "Authorization cancelled."
            throw HelperError.authorizationCancelledOrFailed(msg)
        }
    }

    private func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func copyField<T>(_ value: String, into tuple: inout T) {
        withUnsafeMutablePointer(to: &tuple) { ptr in
            let cap = MemoryLayout<T>.size
            ptr.withMemoryRebound(to: CChar.self, capacity: cap) { dst in
                memset(dst, 0, cap)
                value.withCString { src in
                    let len = min(strlen(src), cap - 1)
                    if len > 0 { memcpy(dst, src, len) }
                }
            }
        }
    }

    private func sendRequest(_ hdr: inout SeHelperMessageHeader, payload: Data?) throws -> (Data, Int32) {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw HelperError.socketConnectionFailed(errno: errno)
        }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            throw HelperError.invalidArgument
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            pathBytes.withUnsafeBytes { src in
                _ = memcpy(dst.baseAddress!, src.baseAddress!, src.count)
            }
        }

        let connRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connRes == 0 else {
            throw HelperError.socketConnectionFailed(errno: errno)
        }

        let wrote: Bool = if let payload {
            payload.withUnsafeBytes { buf in
                SeHelperWriteMessage(fd, &hdr, buf.baseAddress, -1)
            }
        } else {
            SeHelperWriteMessage(fd, &hdr, nil, -1)
        }
        guard wrote else {
            throw HelperError.ipcProtocolError
        }

        var respHdr = SeHelperMessageHeader()
        var respBuf = Data(count: Int(SE_HELPER_MAX_PAYLOAD))
        var respLen: size_t = Int(SE_HELPER_MAX_PAYLOAD)
        var recvdFd: Int32 = -1
        let readOk = respBuf.withUnsafeMutableBytes { dst in
            SeHelperReadMessage(fd, &respHdr, dst.baseAddress, &respLen, &recvdFd)
        }
        guard readOk else {
            if recvdFd >= 0 { Darwin.close(recvdFd) }
            throw HelperError.ipcProtocolError
        }
        guard respHdr.status == SE_HELPER_STATUS_OK.rawValue else {
            if recvdFd >= 0 { Darwin.close(recvdFd) }
            throw HelperError.helperReturnedError(status: respHdr.status)
        }
        return (respBuf.prefix(respLen), recvdFd)
    }
}
