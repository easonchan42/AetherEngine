import Foundation
import Testing
@testable import AetherEngine

@Suite("Quark / Serial Held-Origin Hardening", .serialized, .offCooperativePool)
struct QuarkHardeningTests {
    private static let totalSize: Int64 = 64 * 1024 * 1024

    private enum Mode: Sendable {
        case fast
        /// Deliver `burstBytes` immediately, then drip `dripBytes` every `everyUs` microseconds.
        case burstThenDrip(burstBytes: Int, dripBytes: Int, everyUs: useconds_t)
    }

    private struct RecordedRange: Sendable {
        let rawHeader: String?
        let start: Int64
        let end: Int64?
    }

    private final class RangeRecordingOrigin: @unchecked Sendable {
        let port: UInt16
        private let listener: LoopbackListener
        private let totalSize: Int64
        private let modeFor: @Sendable (_ start: Int64, _ attempt: Int) -> Mode
        private let lock = NSLock()
        private var _stopped = false
        private var _fds: [Int32] = []
        private var _requests: [RecordedRange] = []

        init?(totalSize: Int64, modeFor: @escaping @Sendable (_ start: Int64, _ attempt: Int) -> Mode) {
            guard let listener = LoopbackListener() else { return nil }
            self.listener = listener
            self.port = listener.port
            self.totalSize = totalSize
            self.modeFor = modeFor
            listener.start { [self] fd in admit(fd) }
        }

        var requests: [RecordedRange] {
            lock.lock(); defer { lock.unlock() }
            return _requests
        }

        private var stopped: Bool {
            lock.lock(); defer { lock.unlock() }
            return _stopped
        }

        func stop() {
            lock.lock()
            let already = _stopped
            _stopped = true
            let fds = already ? [] : _fds
            for fd in fds { shutdown(fd, SHUT_RDWR) }
            lock.unlock()
            if !already { listener.stop() }
        }

        private func admit(_ fd: Int32) -> Bool {
            lock.lock()
            if _stopped {
                lock.unlock()
                shutdown(fd, SHUT_RDWR)
                close(fd)
                return false
            }
            _fds.append(fd)
            lock.unlock()
            Thread.detachNewThread { [self] in
                while !stopped, serveOne(fd) {}
                lock.lock()
                _fds.removeAll { $0 == fd }
                close(fd)
                lock.unlock()
            }
            return true
        }

        private func serveOne(_ fd: Int32) -> Bool {
            var buf = [UInt8](repeating: 0, count: 16 * 1024)
            var collected = Data()
            while collected.range(of: Data("\r\n\r\n".utf8)) == nil {
                let n = recv(fd, &buf, buf.count, 0)
                guard n > 0 else { return false }
                collected.append(contentsOf: buf[0..<n])
            }
            let request = String(decoding: collected, as: UTF8.self)
            var rawHeader: String?
            var start: Int64 = 0
            var parsedEnd: Int64?
            var last = totalSize - 1
            if let line = request.components(separatedBy: "\r\n")
                .first(where: { $0.lowercased().hasPrefix("range:") }),
               let eq = line.range(of: "bytes=") {
                let spec = line[eq.upperBound...].trimmingCharacters(in: .whitespaces)
                rawHeader = "bytes=\(spec)"
                let parts = spec.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                if parts.count == 2 {
                    if parts[0].isEmpty, let suffix = Int64(parts[1]) {
                        start = max(0, totalSize - suffix)
                    } else {
                        start = Int64(parts[0]) ?? 0
                        if let end = Int64(parts[1]) {
                            parsedEnd = end
                            last = min(end, totalSize - 1)
                        }
                    }
                }
            }
            lock.lock()
            let attempt = _requests.count + 1
            _requests.append(RecordedRange(rawHeader: rawHeader, start: start, end: parsedEnd))
            lock.unlock()

            let length = max(0, last - start + 1)
            let header = "HTTP/1.1 206 Partial Content\r\n"
                + "Content-Range: bytes \(start)-\(last)/\(totalSize)\r\n"
                + "Content-Length: \(length)\r\n"
                + "Accept-Ranges: bytes\r\n"
                + "Connection: keep-alive\r\n\r\n"
            guard writeAll(fd, Array(header.utf8)) else { return false }

            let mode = modeFor(start, attempt)
            let body = [UInt8](repeating: 0x5A, count: 256 * 1024)
            var sent: Int64 = 0
            switch mode {
            case .fast:
                while sent < length {
                    if stopped { return false }
                    let n = Int(min(Int64(body.count), length - sent))
                    guard writeAll(fd, Array(body[0..<n])) else { return false }
                    sent += Int64(n)
                }
            case .burstThenDrip(let burstBytes, let dripBytes, let everyUs):
                let burstTarget = min(Int64(burstBytes), length)
                while sent < burstTarget {
                    if stopped { return false }
                    let n = Int(min(Int64(body.count), burstTarget - sent))
                    guard writeAll(fd, Array(body[0..<n])) else { return false }
                    sent += Int64(n)
                }
                let startNs = DispatchTime.now().uptimeNanoseconds
                var writes: UInt64 = 0
                while sent < length {
                    if stopped { return false }
                    let n = Int(min(Int64(min(dripBytes, body.count)), length - sent))
                    guard writeAll(fd, Array(body[0..<n])) else { return false }
                    sent += Int64(n)
                    writes += 1
                    let due = startNs + writes * UInt64(everyUs) * 1000
                    let now = DispatchTime.now().uptimeNanoseconds
                    if due > now { usleep(useconds_t((due - now) / 1000)) }
                }
            }
            return true
        }

        private func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
            var off = 0
            while off < bytes.count {
                let n = bytes[off...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
                guard n > 0 else { return false }
                off += n
            }
            return true
        }
    }

    @Test("effectiveForwardLimit expands to 12 MiB only on fast (>=64 Mbps) held serial origins")
    func heldSerialForwardLimit() {
        #expect(AVIOReader.effectiveForwardLimit(
            bytesPerSecond: 20_000_000, ttfbSeconds: 0.25,
            heldConnection: true, requiresSerialRequests: true, paced: false) == 12 * 1024 * 1024)
        #expect(AVIOReader.effectiveForwardLimit(
            bytesPerSecond: 4_000_000, ttfbSeconds: 0.25,
            heldConnection: true, requiresSerialRequests: true, paced: false) == 8 * 1024 * 1024)
        #expect(AVIOReader.effectiveForwardLimit(
            bytesPerSecond: 0, ttfbSeconds: 0.25,
            heldConnection: true, requiresSerialRequests: true, paced: false) == 8 * 1024 * 1024)
        #expect(AVIOReader.effectiveForwardLimit(
            bytesPerSecond: 20_000_000, ttfbSeconds: 0.25,
            heldConnection: true, requiresSerialRequests: true, paced: true) == 8 * 1024 * 1024)
    }

    @Test("resumed held VOD open honors 4 MiB boundsResumedHeadFetch while zero-start stays open-ended")
    @MainActor
    func resumedHeldHeadBound() throws {
        let engine = try AetherEngine()
        var opts = LoadOptions()
        opts.heldSourceConnection = true
        opts.boundsResumedHeadFetch = true
        opts.maxConcurrentSourceRequests = 1

        #expect(engine.playbackOpenProfile(options: opts, resumingAt: 600).boundedInitialFetch
            == DemuxerOpenProfile.resumedHeadFetchBytes)
        #expect(DemuxerOpenProfile.resumedHeadFetchBytes == 4 * 1024 * 1024)
        #expect(engine.playbackOpenProfile(options: opts, resumingAt: 0).boundedInitialFetch == nil)
        #expect(engine.playbackOpenProfile(options: opts, resumingAt: nil).boundedInitialFetch == nil)
    }

    @Test("HeldSourceConnection emits bounded Range when rangeEnd is set and open-ended when nil")
    func heldSourceConnectionRangeHeader() throws {
        let url = URL(string: "http://127.0.0.1:5244/p/quark/movie.mkv")!
        let bounded = try HeldSourceConnection.requestBytes(
            target: url, host: "127.0.0.1", port: 5244, secure: false,
            offset: 0, rangeEnd: 4 * 1024 * 1024 - 1, extraHeaders: [:], userAgent: nil)
        let boundedText = String(decoding: bounded, as: UTF8.self)
        #expect(boundedText.contains("Range: bytes=0-4194303\r\n"))

        let openEnded = try HeldSourceConnection.requestBytes(
            target: url, host: "127.0.0.1", port: 5244, secure: false,
            offset: 12_345, rangeEnd: nil, extraHeaders: [:], userAgent: nil)
        let openText = String(decoding: openEnded, as: UTF8.self)
        #expect(openText.contains("Range: bytes=12345-\r\n"))
    }

    @Test("non-serial trickle delivering [512 KiB, 2 MiB) advances backoff and gives up cleanly",
          .timeLimit(.minutes(2)))
    func nonSerialTrickleDeathZoneGivesUpInsteadOfLooping() async throws {
        let firstRange: Int64 = 1024 * 1024
        // Every refill after the initial 1 MiB delivers 2.5 MiB (>= 512 KiB minReconnectProgress
        // AND >= 2 MiB trickleFloorBytes) and then drips 2 KB / 50 ms (~40 KB/s).
        // `connEndedByTrickle` + `trickleStreak` must NOT reset on either the 600 KiB or 2.5 MiB
        // initial burst and must advance backoff to give up cleanly instead of looping forever.
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { start, _ in
            start == 0 ? .fast : .burstThenDrip(burstBytes: 2560 * 1024, dripBytes: 2 * 1024, everyUs: 50_000)
        }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/deathzone.mkv")!
        let reader = AVIOReader(
            url: url,
            label: "deathzone",
            boundedInitialFetch: firstRange,
            connStallTimeout: 0.4,
            trickleFloorBytes: 2 * 1024 * 1024,
            heldConnection: false,
            backoffScale: 0.01)
        defer { reader.markClosed(); reader.close() }
        try reader.open()
        try await waitFor { !reader.hasLiveConnectionForTesting }

        // Read far past firstRange so repeated trickle ends must eventually hit give-up (`-1`).
        let lastResult: Int32 = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                defer { buf.deallocate() }
                var total = 0
                var last: Int32 = 0
                let target = 48 * 1024 * 1024
                while total < target {
                    last = reader.read(into: buf, size: 256 * 1024)
                    if last <= 0 { break }
                    total += Int(last)
                }
                continuation.resume(returning: last)
            }
        }
        #expect(lastResult == -1, "Expected reader to give up cleanly on persistent trickle, got \(lastResult)")
        #expect(reader.trickleEndCountForTesting >= 12,
                "Expected >= 12 trickle ends before give-up cap, got \(reader.trickleEndCountForTesting)")
        #expect(reader.trickleEndCountForTesting <= 15,
                "Expected give-up right at cap (13), not runaway loop: \(reader.trickleEndCountForTesting)")
    }

    @Test("held serial origin skips trickle-kill on throttled stream and never issues closed 4 MiB detour fetches",
          .timeLimit(.minutes(2)))
    func heldSerialOriginSkipsTrickleKillAndClosedDetours() async throws {
        // Drip at ~160 KB/s (16 KB every 100 ms): below a 2 MiB / 0.5s floor, simulating a
        // temporarily throttled Quark stream (~180 KB/s).
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { start, _ in
            start == 0
                ? .burstThenDrip(burstBytes: 512 * 1024, dripBytes: 16 * 1024, everyUs: 100_000)
                : .fast
        }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/quark-serial.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let reader = AVIOReader(
            url: url,
            label: "quark-serial",
            connStallTimeout: 0.5,
            trickleFloorBytes: 2 * 1024 * 1024,
            heldConnection: true,
            backoffScale: 0.02)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()

        // 1. Read 768 KiB across >1.5s (~3 stall periods) while waiting on the 160 KB/s drip.
        let readBytes: Int = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 64 * 1024)
                defer { buf.deallocate() }
                var got = 0
                while got < 768 * 1024 {
                    let n = reader.read(into: buf, size: 64 * 1024)
                    if n <= 0 { break }
                    got += Int(n)
                }
                continuation.resume(returning: got)
            }
        }
        #expect(readBytes == 768 * 1024)
        #expect(reader.trickleEndCountForTesting == 0,
                "Held serial origin must not trickle-kill a steadily delivering throttled stream")
        #expect(origin.requests.count == 1,
                "Expected single open-ended request during throttled read, got \(origin.requests.map { $0.rawHeader ?? "nil" })")

        // 2. Seek far forward (40 MiB) — spills resident head to detourCache when store is nil —
        // then seek backward into resident byte 0 (0 new requests!) and into non-resident 20 MiB
        // (1 open-ended Range `bytes=20971520-`, 0 closed 4 MiB detour chunks).
        let scrubGot: Int = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 64 * 1024)
                defer { buf.deallocate() }
                // Finish open phase so spilled blocks populate detourCache on reposition.
                reader.markOpenPhaseFinished()
                _ = reader.seek(offset: 40 * 1024 * 1024, whence: SEEK_SET)
                let a = reader.read(into: buf, size: 64 * 1024)
                _ = reader.seek(offset: 20 * 1024 * 1024, whence: SEEK_SET)
                let b = reader.read(into: buf, size: 64 * 1024)
                continuation.resume(returning: Int(max(0, a) + max(0, b)))
            }
        }
        #expect(scrubGot == 128 * 1024)
        let closedRequests = origin.requests.filter { $0.end != nil }
        #expect(closedRequests.isEmpty,
                "Held serial origin must never issue closed 4 MiB detour fetches; saw \(origin.requests.map { $0.rawHeader ?? "nil" })")
    }

    @Test("bounded 4 MiB resumed head on >4 MiB file does not trigger proactive continuation GET during open",
          .timeLimit(.minutes(2)))
    func boundedResumedHeadSuppressesProactiveOpenRefill() async throws {
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { _, _ in .fast }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/resumed-large.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let headBound = DemuxerOpenProfile.resumedHeadFetchBytes
        let reader = AVIOReader(
            url: url,
            label: "resumed-large",
            boundedInitialFetch: headBound,
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.02)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()
        // Wait for the 4 MiB bounded open request to finish completely into the 16 MiB window.
        try await waitFor { !reader.hasLiveConnectionForTesting }
        #expect(origin.requests.count == 1)
        #expect(origin.requests.first?.rawHeader == "bytes=0-\(headBound - 1)")

        // Read 1 MiB inside [0, 4 MiB) during open phase (simulating avformat header parsing).
        // `undrained` is ~3 MiB <= winLowWater (8 MiB), yet NO continuation GET at 4 MiB may fire!
        let parsedBytes: Int = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                defer { buf.deallocate() }
                var got = 0
                while got < 1024 * 1024 {
                    let n = reader.read(into: buf, size: 256 * 1024)
                    if n <= 0 { break }
                    got += Int(n)
                }
                continuation.resume(returning: got)
            }
        }
        #expect(parsedBytes == 1024 * 1024)
        #expect(origin.requests.count == 1,
                "Expected zero proactive continuation GETs after bounded 4 MiB resumed head during open, got \(origin.requests.map { $0.rawHeader ?? "nil" })")

        // Seeking directly to resume offset opens exactly ONE open-ended stream.
        let resumedBytes: Int = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 64 * 1024)
                defer { buf.deallocate() }
                _ = reader.seek(offset: 32 * 1024 * 1024, whence: SEEK_SET)
                let n = reader.read(into: buf, size: 64 * 1024)
                continuation.resume(returning: Int(max(0, n)))
            }
        }
        #expect(resumedBytes == 64 * 1024)
        #expect(origin.requests.count == 2)
        #expect(origin.requests.last?.end == nil,
                "Expected open-ended Range after seeking to resume position, got \(origin.requests.last?.rawHeader ?? "nil")")
    }

    @Test("held serial origin serves resident SourceByteStore hits on backward seek with zero reconnects",
          .timeLimit(.minutes(2)))
    func heldSerialOriginServesResidentStoreHitWithoutReconnecting() async throws {
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { _, _ in .fast }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/resident-hit.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let store = SourceByteStore.forSession(url: url, memoryBudgetBytes: 16 * 1024 * 1024)
        let reader = AVIOReader(
            url: url,
            label: "resident-hit",
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.02,
            sourceByteStore: store)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()

        // Read 9 MiB (> 8 MiB detourReanchorBytes) at byte 0 to populate store[0..<9 MiB),
        // then seek far forward to 32 MiB (shifts window to 32 MiB), then seek back to byte 0
        // and read the entire 9 MiB sequentially: MUST hit resident store with 0 new GETs and
        // MUST NOT prematurely tear down the held connection at the 8 MiB detour threshold.
        let residentBytes = 9 * 1024 * 1024
        let (reqCountBeforeBackSeek, reqCountAfterBackSeek, backRead) = await withCheckedContinuation {
            (continuation: CheckedContinuation<(Int, Int, Int), Never>) in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                defer { buf.deallocate() }
                var primed = 0
                while primed < residentBytes {
                    let n = reader.read(into: buf, size: Int32(min(256 * 1024, residentBytes - primed)))
                    if n <= 0 { break }
                    primed += Int(n)
                }
                reader.markOpenPhaseFinished()
                _ = reader.seek(offset: 32 * 1024 * 1024, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 64 * 1024)
                let before = origin.requests.count
                _ = reader.seek(offset: 0, whence: SEEK_SET)
                var got = 0
                while got < residentBytes {
                    let n = reader.read(into: buf, size: Int32(min(256 * 1024, residentBytes - got)))
                    if n <= 0 { break }
                    got += Int(n)
                }
                let after = origin.requests.count
                continuation.resume(returning: (before, after, got))
            }
        }
        #expect(backRead == residentBytes)
        #expect(reqCountAfterBackSeek == reqCountBeforeBackSeek,
                "Resident >8 MiB SourceByteStore hit on held serial origin must not tear down held connection or open a new Range request")
    }
}
