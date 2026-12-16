import SwiftUI
import SoftEtherKit

@MainActor
final class SoftEtherMacAppState: ObservableObject {
    @Published var host = "127.0.0.1"
    @Published var port: String = "443"
    @Published var hub = "DEFAULT"
    @Published var username = ""
    @Published var password = ""
    @Published var statusMessage = "Idle"
    @Published var helperAvailable = false
    private var activeTunFd: Int32 = -1

    let engine = SoftEtherEngine.shared
    let helper = HelperClient()

    init() {
        bootstrap()
    }

    func bootstrap() {
        do {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
                .appendingPathComponent("SoftEtherMacApp", isDirectory: true)
            try FileManager.default.createDirectory(at: appSupport, withIntermediateDirectories: true)
            try engine.initialize(configDirectory: appSupport)
            refreshHelperStatus()
        } catch {
            statusMessage = error.localizedDescription
        }
    }

    func refreshHelperStatus() {
        helperAvailable = helper.isAvailable()
    }

    func toggleServer() {
        do {
            if engine.activeMode == .server {
                engine.stopServer()
                statusMessage = "Server stopped."
            } else {
                try engine.startServer(listenIP: "", disableDefaultListeners: false, enableDdns: false)
                statusMessage = "Server started."
            }
        } catch {
            statusMessage = error.localizedDescription
        }
    }

    func toggleClient() {
        do {
            if engine.activeMode == .client {
                _ = engine.setClientTunFd(-1)
                engine.disconnectClient()
                if activeTunFd >= 0 {
                    close(activeTunFd)
                    activeTunFd = -1
                }
                try? helper.clearRoutes()
                statusMessage = "Client disconnected."
            } else {
                guard helper.isAvailable() else {
                    statusMessage = "Install privileged helper first."
                    return
                }
                let (fd, ifname) = try helper.openUtun()
                activeTunFd = fd
                let p = UInt16(port) ?? 443
                let cfg = SoftEtherClientConfig(
                    host: host,
                    port: p,
                    hub: hub,
                    username: username,
                    password: password,
                    verifyServerCert: true,
                    allowInsecureSelfSigned: false,
                    tunFd: fd
                )
                try engine.connectClient(cfg)
                statusMessage = "Connecting to \(host):\(p) on \(ifname)..."
            }
        } catch {
            if activeTunFd >= 0 {
                close(activeTunFd)
                activeTunFd = -1
            }
            statusMessage = error.localizedDescription
        }
    }
}

@main
struct SoftEtherMacApp: App {
    @StateObject private var state = SoftEtherMacAppState()

    var body: some Scene {
        WindowGroup("SoftEther VPN for macOS") {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Label(
                        "Engine Mode: \(state.engine.activeMode.rawValue)",
                        systemImage: state.engine.activeMode == .idle ? "network.slash" : "network"
                    )
                    .font(.headline)
                    Spacer()
                    Text(state.helperAvailable ? "Helper Ready" : "Helper Not Installed")
                        .foregroundStyle(state.helperAvailable ? .green : .secondary)
                }

                Form {
                    TextField("Host", text: $state.host)
                    TextField("Port", text: $state.port)
                    TextField("Virtual Hub", text: $state.hub)
                    TextField("Username", text: $state.username)
                    SecureField("Password", text: $state.password)
                }

                HStack {
                    Button(state.engine.activeMode == .client ? "Disconnect Client" : "Connect Client") {
                        state.toggleClient()
                    }
                    .disabled(state.engine.activeMode == .server)
                    Button(state.engine.activeMode == .server ? "Stop Server" : "Start Server") {
                        state.toggleServer()
                    }
                    .disabled(state.engine.activeMode == .client)
                    Button("Refresh Helper") {
                        state.refreshHelperStatus()
                    }
                }

                Text(state.statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding()
            .frame(minWidth: 460, minHeight: 300)
        }

        MenuBarExtra("SoftEther", systemImage: "lock.shield") {
            Text("Mode: \(state.engine.activeMode.rawValue)")
            Button("Refresh Helper Status") {
                state.refreshHelperStatus()
            }
            Divider()
            Button("Quit") {
                if state.engine.activeMode == .client {
                    try? state.helper.clearRoutes()
                } else if state.engine.activeMode == .server {
                    try? state.helper.disablePortForward()
                }
                state.engine.shutdown()
                NSApplication.shared.terminate(nil)
            }
        }
    }
}
