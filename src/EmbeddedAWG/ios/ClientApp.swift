import SwiftUI
import UniformTypeIdentifiers
import NetworkExtension

@main
struct ClientApp: App {
    var body: some Scene { WindowGroup { ConnectionView() } }
}

struct ConnectionView: View {
    @State private var manager: NETunnelProviderManager?
    @State private var status: NEVPNStatus = .invalid
    @State private var account: Data?
    @State private var profile: Data?
    @State private var selectingAccount = true
    @State private var picking = false
    @State private var default4 = false
    @State private var busy = false
    @State private var problem = ""
    private var providerID: String { (Bundle.main.bundleIdentifier ?? "") + ".Tunnel" }
    private var idle: Bool { status == .disconnected || status == .invalid }

    var body: some View {
        NavigationView {
            Form {
                Section("Session") {
                    Text(label)
                    Toggle("Route IPv4 and DNS through the hub", isOn: $default4)
                        .disabled(!idle || busy)
                    Text("By default only hub subnets use the VPN. IPv6 always uses the hub prefix only when enabled in the account. Other IPv6 traffic stays outside the VPN.")
                        .font(.footnote)
                }
                Section("Session files") {
                    Button(account == nil ? "Choose SoftEther account" : "Replace SoftEther account") {
                        selectingAccount = true
                        picking = true
                    }
                    Button(profile == nil ? "Choose AWG JSON" : "Replace AWG JSON") {
                        selectingAccount = false
                        picking = true
                    }
                    Button("Clear files", role: .destructive) { account = nil; profile = nil }
                }.disabled(!idle || busy)
                Section {
                    if idle {
                        Button("Connect") { Task { await connect() } }
                            .disabled(account == nil || profile == nil || busy)
                    } else {
                        Button("Disconnect") { manager?.connection.stopVPNTunnel() }
                            .disabled(status == .disconnecting)
                    }
                    if !problem.isEmpty { Text(problem).foregroundColor(.red) }
                }
            }.navigationTitle("SoftEther")
        }
        .navigationViewStyle(.stack)
        .task { await load() }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
            status = manager?.connection.status ?? .invalid
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let limit = selectingAccount ? 1048576 : 65536
                var data = Data()
                while data.count <= limit {
                    guard let chunk = try file.read(upToCount: limit + 1 - data.count), !chunk.isEmpty else { break }
                    data.append(chunk)
                }
                guard (1...limit).contains(data.count), !data.contains(0),
                      String(data: data, encoding: .utf8) != nil else { throw CocoaError(.fileReadCorruptFile) }
                if selectingAccount { account = data } else { profile = data }
                problem = ""
            } catch {
                if selectingAccount { account = nil } else { profile = nil }
                problem = "Could not read the selected profile."
            }
        }
    }

    private var label: String {
        switch status {
        case .connected: return "Connected"
        case .connecting: return "Connecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnecting: return "Disconnecting…"
        default: return "Disconnected"
        }
    }

    @MainActor private func load() async {
        busy = true
        defer { busy = false }
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
                ?? NETunnelProviderManager()
            status = manager?.connection.status ?? .invalid
            problem = ""
        } catch { problem = "Unable to load VPN preferences." }
    }

    @MainActor private func connect() async {
        guard !busy, idle, let account = account, let profile = profile else { return }
        if manager == nil { await load() }
        guard let vpn = manager, idle else { return }
        busy = true
        defer { busy = false }
        do {
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = providerID
            config.serverAddress = "SoftEther Virtual Hub"
            vpn.protocolConfiguration = config
            vpn.localizedDescription = "SoftEther"
            vpn.isEnabled = true
            try await vpn.saveToPreferences()
            try await vpn.loadFromPreferences()
            guard let session = vpn.connection as? NETunnelProviderSession else { throw POSIXError(.EINVAL) }
            try session.startTunnel(options: ["account": account as NSData, "transport": profile as NSData, "default4": NSNumber(value: default4)])
            status = session.status
            problem = ""
        } catch { problem = "Cannot start the VPN. Check profiles and VPN permission." }
    }
}
