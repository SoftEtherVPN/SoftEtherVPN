import XCTest
import Foundation
@testable import SoftEtherKit

final class SoftEtherEngineTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
        tempDir = base.appendingPathComponent("se-swift-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        SoftEtherEngine.shared.shutdown()
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testModeExclusivityAndWpcValidation() throws {
        let engine = SoftEtherEngine.shared
        try engine.initialize(configDirectory: tempDir)

        XCTAssertEqual(engine.activeMode, .idle)

        // Start Server -> mode switches to .server
        try engine.startServer(listenIP: "127.0.0.1", disableDefaultListeners: true, enableDdns: false)
        XCTAssertEqual(engine.activeMode, .server)

        // Attempting client connection while server is active must throw .modeConflict
        let badClientCfg = SoftEtherClientConfig(
            host: "127.0.0.1",
            port: 15556,
            hub: "SWIFTHUB",
            username: "u",
            password: "p",
            verifyServerCert: true,
            allowInsecureSelfSigned: false,
            pinnedServerSha1: nil,
            tunFd: -1
        )
        XCTAssertThrowsError(try engine.connectClient(badClientCfg)) { err in
            XCTAssertEqual(err as? EngineError, .modeConflict)
        }

        // Provision hub, user, SecureNAT, fail-closed ACLs, and listener
        try engine.ensureHub(name: "SWIFTHUB", adminPassword: "AdminPass123!", maxSessions: 16, noEnum: false, online: true)
        try engine.ensureUser(hub: "SWIFTHUB", username: "swiftuser", password: "swiftpass")
        try engine.enableSecureNat(hub: "SWIFTHUB", config: SoftEtherSecureNatConfig(
            enable: true,
            virtualIP: "192.168.31.1",
            virtualMask: "255.255.255.0",
            useNat: true,
            mtu: 1500,
            useDhcp: true,
            dhcpLeaseStart: "192.168.31.10",
            dhcpLeaseEnd: "192.168.31.100",
            dhcpSubnetMask: "255.255.255.0",
            dhcpExpireSec: 3600,
            dhcpGateway: "192.168.31.1",
            dhcpDns1: "192.168.31.1"
        ))

        // Invalid CIDR must throw without wiping valid ACL
        let validRule = SoftEtherAclRule(
            active: true,
            priority: 100,
            discard: true,
            srcCIDR: "0.0.0.0/0",
            dstCIDR: "192.168.0.0/16",
            note: "Block RFC1918"
        )
        try engine.replaceAcls(hub: "SWIFTHUB", rules: [validRule])

        let badRule = SoftEtherAclRule(
            active: true,
            priority: 50,
            discard: true,
            srcCIDR: "0.0.0.0/0",
            dstCIDR: "10.0.0.0/99",
            note: "Bad CIDR"
        )
        XCTAssertThrowsError(try engine.replaceAcls(hub: "SWIFTHUB", rules: [badRule]))

        try engine.setListener(port: 15556, enabled: true)
        try engine.setDnsProxyVgsHostname("relay-test.example.invalid")

        let reqPack = SoftEtherPack()
        reqPack.addString("ping", value: "1")

        // WPC must reject plain http://
        XCTAssertThrowsError(try engine.wpcCall(
            url: URL(string: "http://127.0.0.1:15556/")!,
            functionName: "ping",
            request: reqPack
        )) { err in
            XCTAssertEqual(err as? EngineError, .insecureUrlScheme)
        }

        // WPC must reject maxRecvBytes > 38 MiB
        XCTAssertThrowsError(try engine.wpcCall(
            url: URL(string: "https://127.0.0.1:15556/")!,
            functionName: "ping",
            request: reqPack,
            options: SoftEtherWpcOptions(maxRecvBytes: 64 * 1024 * 1024)
        )) { err in
            XCTAssertEqual(err as? EngineError, .invalidArgument)
        }

        // WPC must reject untrusted self-signed cert
        XCTAssertThrowsError(try engine.wpcCall(
            url: URL(string: "https://127.0.0.1:15556/")!,
            functionName: "ping",
            request: reqPack,
            options: SoftEtherWpcOptions(timeoutConnectMs: 1500, timeoutCommMs: 1500, maxRecvBytes: 4096)
        ))

        let stats = try engine.serverStats(hub: "SWIFTHUB")
        XCTAssertTrue(stats.running)
        XCTAssertGreaterThanOrEqual(stats.numHubs, 1)
        XCTAssertTrue(stats.secureNatEnabled)
        XCTAssertEqual(stats.aclCount, 1)

        engine.stopServer()
        XCTAssertEqual(engine.activeMode, .idle)
    }

    func testClientRejectsServerStartWhileConnectedAndHelperSocketValidation() throws {
        let engine = SoftEtherEngine.shared
        try engine.initialize(configDirectory: tempDir)

        var sv: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &sv), 0)
        defer {
            _ = engine.setClientTunFd(-1)
            engine.disconnectClient()
            if sv[0] >= 0 { close(sv[0]) }
            if sv[1] >= 0 { close(sv[1]) }
        }

        let cfg = SoftEtherClientConfig(
            host: "127.0.0.1",
            port: 15999,
            hub: "NONEXISTENT",
            username: "u",
            password: "p",
            verifyServerCert: true,
            allowInsecureSelfSigned: false,
            pinnedServerSha1: nil,
            tunFd: sv[0]
        )
        try engine.connectClient(cfg)
        XCTAssertEqual(engine.activeMode, .client)

        XCTAssertThrowsError(try engine.startServer(listenIP: "127.0.0.1", disableDefaultListeners: true, enableDdns: false)) { err in
            XCTAssertEqual(err as? EngineError, .modeConflict)
        }

        // HelperClient validates port-forward inputs before IPC
        let helper = HelperClient(socketPath: tempDir.appendingPathComponent("missing.sock").path)
        XCTAssertThrowsError(try helper.enablePortForward(extIfname: "en0;id", enableTcp443: true, localTcpPort: 4443, enableIpsecUdp: false, localIkePort: 10500, localNattPort: 14500)) { err in
            XCTAssertEqual(err as? HelperError, .invalidArgument)
        }
        XCTAssertThrowsError(try helper.enablePortForward(extIfname: "en0", enableTcp443: true, localTcpPort: 80, enableIpsecUdp: false, localIkePort: 10500, localNattPort: 14500)) { err in
            XCTAssertEqual(err as? HelperError, .invalidArgument)
        }
    }

    func testPackAndKeychainAccountNaming() throws {
        let pack = SoftEtherPack()
        pack.addString("k", value: "v")
        pack.addUniString("u", value: "São Paulo Relay")
        pack.addUniString("u_empty", value: "")
        pack.addInt("i", value: 42)
        pack.addInt64("i64", value: 9876543210)
        pack.addBool("b", value: true)
        pack.addData("d", value: Data([1, 2, 3, 4]))

        XCTAssertEqual(pack.getString("k"), "v")
        XCTAssertNil(pack.getString("u"))
        XCTAssertEqual(pack.getUniString("u"), "São Paulo Relay")
        XCTAssertEqual(pack.getUniString("u_empty"), "")
        XCTAssertEqual(pack.getInt("i"), 42)
        XCTAssertEqual(pack.getInt64("i64"), 9876543210)
        XCTAssertEqual(pack.getBool("b"), true)
        XCTAssertEqual(pack.getData("d"), Data([1, 2, 3, 4]))

        let store = KeychainStore(service: "org.softether.macos.tests.\(UUID().uuidString)")
        let secret = Data("secret-ddns-key-bytes".utf8)
        try store.save(account: "test-key", data: secret)
        XCTAssertEqual(try store.load(account: "test-key"), secret)
        try store.delete(account: "test-key")
        XCTAssertNil(try store.load(account: "test-key"))
    }
}
