import Darwin
import Foundation
import NetworkExtension

/// Retain one relay per provider. The session owner retains the Cedar descriptor.
/// All state changes run on queue, including callbacks arriving after a rebind.
final class PacketRelay {
    private let queue = DispatchQueue(label: "org.softether.packet-flow")
    private let flow: NEPacketTunnelFlow
    private var source: DispatchSourceRead?
    private var descriptor: Int32 = -1
    private var generation: UInt64 = 0
    private var reading = false
    private let failed: (Error) -> Void

    init(flow: NEPacketTunnelFlow, failed: @escaping (Error) -> Void) {
        self.flow = flow
        self.failed = failed
    }

    // Takes ownership of the flow end of SEAttachPacketChannel.
    func start(fd: Int32) {
        queue.async {
            guard fd >= 0 else { self.failed(POSIXError(.EBADF)); return }
            self.detach()
            let current = self.generation
            self.descriptor = fd
            let watcher = DispatchSource.makeReadSource(fileDescriptor: fd, queue: self.queue)
            self.source = watcher
            watcher.setEventHandler { [weak self] in
                guard let self = self, self.generation == current else { return }
                self.drain()
            }
            watcher.setCancelHandler { Darwin.close(fd) }
            watcher.resume()
            self.requestPackets()
        }
    }

    func stop(completion: @escaping () -> Void) {
        queue.async {
            self.detach()
            completion()
        }
    }

    private func detach() {
        generation &+= 1
        source?.cancel()
        source = nil
        descriptor = -1
    }

    private func fail(_ code: Int32) {
        detach()
        failed(POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO))
    }

    private func requestPackets() {
        guard descriptor >= 0, !reading else { return }
        reading = true
        let current = generation
        flow.readPackets { [weak self] packets, protocols in
            guard let relay = self else { return }
            relay.queue.async {
                relay.reading = false
                if current == relay.generation {
                    guard packets.count == protocols.count else { relay.fail(EINVAL); return }
                    for (data, family) in zip(packets, protocols) {
                        let result = data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                            SEChannelSend(relay.descriptor, bytes.bindMemory(to: UInt8.self).baseAddress,
                                          bytes.count, family.int32Value)
                        }
                        if result < 0 { relay.fail(-result); return }
                    }
                }
                relay.requestPackets()
            }
        }
    }

    private func drain() {
        var buffer = [UInt8](repeating: 0, count: Int(SE_PACKET_LIMIT) + 1)
        var packets = [Data]()
        var protocols = [NSNumber]()
        for _ in 0..<32 {
            var family: Int32 = 0
            let size = buffer.withUnsafeMutableBufferPointer {
                SEChannelReceive(descriptor, $0.baseAddress, $0.count, &family)
            }
            if size == 0 { break }
            if size == -EBADMSG { continue }
            if size < 0 { fail(-size); return }
            packets.append(Data(buffer.prefix(Int(size))))
            protocols.append(NSNumber(value: family))
        }
        if !packets.isEmpty && !flow.writePackets(packets, withProtocols: protocols) {
            fail(EIO)
        }
    }

    deinit { source?.cancel() }
}
