import Foundation
import Testing
import AetherLibavcodec
import AetherLibavformat
import AetherLibavutil
@testable import AetherEngine

@Suite("Quark / Serial Held-Origin Hardening", .serialized, .offCooperativePool)
struct QuarkHardeningTests {
    private static let totalSize: Int64 = 64 * 1024 * 1024

    private enum Mode: Sendable {
        case fast
        /// Deliver `burstBytes` immediately, then drip `dripBytes` every `everyUs` microseconds.
        case burstThenDrip(burstBytes: Int, dripBytes: Int, everyUs: useconds_t)
        /// Deliver `bytes` immediately, then park until the client closes the TCP connection.
        case deliverThenWaitForClose(bytes: Int)
        /// Cap the 206 Content-Range / Content-Length response cleanly at `maxBytes`.
        case serverCapped206(maxBytes: Int)
        /// Deliver `afterBytes` of a 206 body and abruptly close the TCP connection mid-stream.
        case dropMidStream(afterBytes: Int)
        /// Respond 200 without Content-Length (forces open-time size-probe fallback).
        case status200NoLength
    }

    private struct RecordedRange: Sendable {
        let method: String
        let rawHeader: String?
        let start: Int64
        let end: Int64?
    }

    private final class RangeRecordingOrigin: @unchecked Sendable {
        let port: UInt16
        private let listener: LoopbackListener
        private let totalSize: Int64
        private let patternedBody: Bool
        private let prefixOverride: Data?
        private let rawBody: Data?
        private let modeFor: @Sendable (_ start: Int64, _ end: Int64?, _ attempt: Int) -> Mode
        private let lock = NSLock()
        private var _stopped = false
        private var _fds: [Int32] = []
        private var _requests: [RecordedRange] = []
        private var _inflight = 0
        private var _peakInflight = 0

        init?(totalSize: Int64,
              patternedBody: Bool = false,
              prefixOverride: Data? = nil,
              rawBody: Data? = nil,
              modeFor: @escaping @Sendable (_ start: Int64, _ attempt: Int) -> Mode) {
            guard let listener = LoopbackListener() else { return nil }
            self.listener = listener
            self.port = listener.port
            self.totalSize = rawBody.map { Int64($0.count) } ?? totalSize
            self.patternedBody = patternedBody
            self.prefixOverride = prefixOverride
            self.rawBody = rawBody
            self.modeFor = { start, _, attempt in modeFor(start, attempt) }
            listener.start { [self] fd in admit(fd) }
        }

        init?(totalSize: Int64,
              patternedBody: Bool = false,
              prefixOverride: Data? = nil,
              rawBody: Data? = nil,
              modeForRange: @escaping @Sendable (_ start: Int64, _ end: Int64?, _ attempt: Int) -> Mode) {
            guard let listener = LoopbackListener() else { return nil }
            self.listener = listener
            self.port = listener.port
            self.totalSize = rawBody.map { Int64($0.count) } ?? totalSize
            self.patternedBody = patternedBody
            self.prefixOverride = prefixOverride
            self.rawBody = rawBody
            self.modeFor = modeForRange
            listener.start { [self] fd in admit(fd) }
        }

        var requests: [RecordedRange] {
            lock.lock(); defer { lock.unlock() }
            return _requests
        }

        var peakInflight: Int {
            lock.lock(); defer { lock.unlock() }
            return _peakInflight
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
            let method = request.split(separator: " ", maxSplits: 1).first.map(String.init) ?? "GET"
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
            _requests.append(RecordedRange(method: method, rawHeader: rawHeader, start: start, end: parsedEnd))
            _inflight += 1
            _peakInflight = max(_peakInflight, _inflight)
            lock.unlock()
            defer {
                lock.lock()
                _inflight = max(0, _inflight - 1)
                lock.unlock()
            }

            let mode = modeFor(start, parsedEnd, attempt)
            if case .status200NoLength = mode {
                let header = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                _ = writeAll(fd, Array(header.utf8))
                return false
            }
            if case .serverCapped206(let maxBytes) = mode, maxBytes > 0 {
                last = min(last, start + Int64(maxBytes) - 1)
            }
            let length = max(0, last - start + 1)
            let header = "HTTP/1.1 206 Partial Content\r\n"
                + "Content-Range: bytes \(start)-\(last)/\(totalSize)\r\n"
                + "Content-Length: \(length)\r\n"
                + "Accept-Ranges: bytes\r\n"
                + "Connection: keep-alive\r\n\r\n"
            guard writeAll(fd, Array(header.utf8)) else { return false }
            if method == "HEAD" { return true }

            let fillSlice: (Int64, Int) -> [UInt8] = { offset, count in
                if let rawBody = self.rawBody {
                    let lo = Int(min(offset, Int64(rawBody.count)))
                    let hi = min(rawBody.count, lo + count)
                    return Array(rawBody[lo..<hi])
                }
                if !self.patternedBody, self.prefixOverride == nil {
                    return [UInt8](repeating: 0x5A, count: count)
                }
                var out = [UInt8](repeating: 0x5A, count: count)
                if self.patternedBody {
                    for i in 0..<count {
                        out[i] = ThrottledOriginServer.patternByte(at: offset + Int64(i))
                    }
                }
                if let prefix = self.prefixOverride, offset < Int64(prefix.count) {
                    let overlapStart = Int(offset)
                    let overlapCount = min(count, prefix.count - overlapStart)
                    prefix.copyBytes(to: &out, from: overlapStart..<(overlapStart + overlapCount))
                }
                return out
            }
            var sent: Int64 = 0
            let chunkCap = 256 * 1024
            switch mode {
            case .fast, .serverCapped206:
                while sent < length {
                    if stopped { return false }
                    let n = Int(min(Int64(chunkCap), length - sent))
                    guard writeAll(fd, fillSlice(start + sent, n)) else { return false }
                    sent += Int64(n)
                }
            case .deliverThenWaitForClose(let bytes):
                let target = min(Int64(bytes), length)
                while sent < target {
                    if stopped { return false }
                    let n = Int(min(Int64(chunkCap), target - sent))
                    guard writeAll(fd, fillSlice(start + sent, n)) else { return false }
                    sent += Int64(n)
                }
                // Wait until the client closes or cancels this connection.
                var drain = [UInt8](repeating: 0, count: 64)
                while !stopped {
                    var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                    let ready = poll(&pfd, 1, 20)
                    if ready > 0 {
                        if (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 { return false }
                        let r = recv(fd, &drain, drain.count, MSG_PEEK)
                        if r <= 0 { return false }
                    }
                }
                return false
            case .burstThenDrip(let burstBytes, let dripBytes, let everyUs):
                let burstTarget = min(Int64(burstBytes), length)
                while sent < burstTarget {
                    if stopped { return false }
                    let n = Int(min(Int64(chunkCap), burstTarget - sent))
                    guard writeAll(fd, fillSlice(start + sent, n)) else { return false }
                    sent += Int64(n)
                }
                let startNs = DispatchTime.now().uptimeNanoseconds
                var writes: UInt64 = 0
                while sent < length {
                    if stopped { return false }
                    let n = Int(min(Int64(min(dripBytes, chunkCap)), length - sent))
                    guard writeAll(fd, fillSlice(start + sent, n)) else { return false }
                    sent += Int64(n)
                    writes += 1
                    let due = startNs + writes * UInt64(everyUs) * 1000
                    while !stopped {
                        let now = DispatchTime.now().uptimeNanoseconds
                        if now >= due { break }
                        let waitMs = Int32(min(50, max(1, (due - now) / 1_000_000)))
                        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                        let ready = poll(&pfd, 1, waitMs)
                        if ready > 0 {
                            if (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 { return false }
                            var probeByte: UInt8 = 0
                            if recv(fd, &probeByte, 1, MSG_PEEK) <= 0 { return false }
                        }
                    }
                }
            case .dropMidStream(let afterBytes):
                let target = min(Int64(afterBytes), length)
                while sent < target {
                    if stopped { return false }
                    let n = Int(min(Int64(chunkCap), target - sent))
                    guard writeAll(fd, fillSlice(start + sent, n)) else { return false }
                    sent += Int64(n)
                }
                return false
            case .status200NoLength:
                return false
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

    // MARK: - Infuse 1:1 Quark Wire Parity Tests

    /// Minimal EBML + Segment + SeekHead prefix whose SeekHead names trailing Cues and Tags,
    /// parsed by `SourcePrewarmPlan.isMatroska` / `firstTrailingObject`.
    private static func makeMKVSeekHeadPrefix(cuesOffset: Int64, tagsOffset: Int64) -> Data {
        func vint4(_ v: Int) -> Data {
            Data([UInt8(0x10 | ((v >> 24) & 0x0F)), UInt8((v >> 16) & 0xFF),
                  UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)])
        }
        func idBytes(_ id: UInt64) -> Data {
            var out: [UInt8] = []
            var started = false
            for shift in stride(from: 56, through: 0, by: -8) {
                let b = UInt8((id >> UInt64(shift)) & 0xFF)
                if b != 0 { started = true }
                if started { out.append(b) }
            }
            return Data(out)
        }
        func elem(_ id: UInt64, _ payload: Data) -> Data { idBytes(id) + vint4(payload.count) + payload }
        func be64(_ v: Int64) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
        func seekEntry(_ id: UInt64, _ pos: Int64) -> Data {
            elem(0x4DBB, elem(0x53AB, idBytes(id)) + elem(0x53AC, be64(pos)))
        }
        let ebml = elem(0x1A45_DFA3, Data(count: 31))
        let segHeader = idBytes(0x1853_8067) + vint4(1 << 27)
        let dataStart = Int64(ebml.count + segHeader.count)
        let seekHead = elem(0x114D_9B74,
                            seekEntry(0x1C53_BB6B, cuesOffset - dataStart)
                            + seekEntry(0x1254_C367, tagsOffset - dataStart))
        let tracks = elem(0x1654_AE6B, Data(count: 64))
        return ebml + segHeader + seekHead + tracks
    }

    @Test("RMVB/MKV micro-backward seek storm (-1B, -16KiB, -128KiB, -256KiB, -512KiB) costs 0 extra GETs on serial held origin",
          .timeLimit(.minutes(2)))
    func heldSerialOriginAbsorbsMicroBackwardSeekStormWithZeroExtraGets() async throws {
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, patternedBody: true) { _, _ in .fast }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/hero-sp.rmvb")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let store = SourceByteStore.forSession(url: url, memoryBudgetBytes: 32 * 1024 * 1024)
        let reader = AVIOReader(
            url: url,
            label: "rmvb-microseek",
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.02,
            sourceByteStore: store)
        defer { reader.markClosed(); reader.close(); store.end() }
        reader.playIntentProvider = { true }
        try reader.open()

        let (reqAfterMidSeek, reqAfterBackProbes, postOpenBoundaryZeroExtra, allBytesMatched) = await withCheckedContinuation {
            (continuation: CheckedContinuation<(Int, Int, Bool, Bool), Never>) in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 64 * 1024)
                defer { buf.deallocate() }
                func verifyBackwardProbes(anchor: Int64, deltas: [Int64]) -> Bool {
                    for delta in deltas {
                        let pos = anchor - delta
                        _ = reader.seek(offset: pos, whence: SEEK_SET)
                        let want = min(4096, Int(delta))
                        let n = reader.read(into: buf, size: Int32(want))
                        if n != want { return false }
                        for i in 0..<Int(n) {
                            if buf[i] != ThrottledOriginServer.patternByte(at: pos + Int64(i)) {
                                return false
                            }
                        }
                    }
                    return true
                }
                // Open header read at byte 0.
                _ = reader.read(into: buf, size: 64 * 1024)
                // Jump mid-file (simulating RMVB INDX / container seek) — 1 cushioned GET.
                let anchor: Int64 = 30 * 1024 * 1024 + 700 * 1024
                _ = reader.seek(offset: anchor, whence: SEEK_SET)
                let first = reader.read(into: buf, size: 16 * 1024)
                var ok = first == 16 * 1024
                let afterMid = origin.requests.count

                // Rapid backward probes: -1 B, -16 KiB, -128 KiB, -256 KiB, -512 KiB.
                if ok {
                    ok = verifyBackwardProbes(anchor: anchor, deltas: [1, 16 * 1024, 128 * 1024, 256 * 1024, 512 * 1024])
                }
                let afterProbes = origin.requests.count

                // Post-open forward seeks near 4 MiB SourceByteStore boundaries (`32 MiB` and
                // `40 MiB + 16 KiB`) must still absorb -1B/-16KiB/-128KiB micro-backward probes
                // with 0 extra GETs.
                reader.markOpenPhaseFinished()
                var boundaryZeroExtra = true
                for boundaryAnchor: Int64 in [32 * 1024 * 1024, 40 * 1024 * 1024 + 16 * 1024] {
                    _ = reader.seek(offset: boundaryAnchor, whence: SEEK_SET)
                    if reader.read(into: buf, size: 16 * 1024) != 16 * 1024 { ok = false }
                    let reqAtAnchor = origin.requests.count
                    if !verifyBackwardProbes(anchor: boundaryAnchor, deltas: [1, 16 * 1024, 128 * 1024]) {
                        ok = false
                    }
                    if origin.requests.count != reqAtAnchor { boundaryZeroExtra = false }
                }
                continuation.resume(returning: (afterMid, afterProbes, boundaryZeroExtra, ok))
            }
        }
        #expect(allBytesMatched, "Backward micro-seek reads must return exact pattern bytes")
        #expect(reqAfterMidSeek == 2, "Expected 1 open GET + 1 cushioned mid-file GET, got \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(reqAfterBackProbes == reqAfterMidSeek,
                "1B/16KiB/128KiB/256KiB/512KiB backward probes must cost 0 extra GETs, got \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(postOpenBoundaryZeroExtra,
                "Post-open forward seeks at 32 MiB / 40 MiB+16 KiB must absorb -1B/-16KiB/-128KiB probes with 0 extra GETs: \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)

        // Partial residency at `[blockFloor, seekOffset)` with `seekOffset - blockFloor < 128 KiB`:
        // pre-seed `[44 MiB, 44 MiB + 32 KiB)` in `store` and seek to `44 MiB + 48 KiB`.
        // `storePlanStart == 44 MiB > start == 44 MiB - 80 KiB` returns `.feed` from `store` and
        // MUST advance `winStart`/`offset`/`feedOffset` cleanly without livelocking.
        let partialBlockFloor: Int64 = 44 * 1024 * 1024
        var seed = Data(count: 32 * 1024)
        for i in 0..<seed.count {
            seed[i] = ThrottledOriginServer.patternByte(at: partialBlockFloor + Int64(i))
        }
        seed.withUnsafeBytes { _ = store.write($0, at: partialBlockFloor, claim: nil) }
        let partialSeekTarget = partialBlockFloor + 48 * 1024
        let partialBytesOK: Bool = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 16 * 1024)
                defer { buf.deallocate() }
                _ = reader.seek(offset: partialSeekTarget, whence: SEEK_SET)
                let n = reader.read(into: buf, size: 16 * 1024)
                guard n == 16 * 1024 else { continuation.resume(returning: false); return }
                for i in 0..<Int(n) {
                    if buf[i] != ThrottledOriginServer.patternByte(at: partialSeekTarget + Int64(i)) {
                        continuation.resume(returning: false)
                        return
                    }
                }
                continuation.resume(returning: true)
            }
        }
        #expect(partialBytesOK,
                "Partial SourceByteStore residency at [blockFloor, seekTarget) must serve without .feed livelock")
    }

    @Test("serial held origin without SourceByteStore retains recent small seek windows in recentSeekSpans",
          .timeLimit(.minutes(2)))
    func recentSeekSpansRetainsSmallUnalignedSeekWindowsWithoutStore() async throws {
        // Cap each response to 1 MiB (<= 2 MiB recentSeekSpanMaxBytes) so discarded seek windows
        // qualify for `recentSeekSpans` retention deterministically.
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, patternedBody: true) { _, _ in
            .serverCapped206(maxBytes: 1024 * 1024)
        }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/recent-seek-span.rmvb")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let reader = AVIOReader(
            url: url,
            label: "recent-seek-span",
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.02)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()
        // Wait for the 1 MiB server-capped open connection to finish before seeking so loopback
        // socket teardown never overlaps the next request.
        try await waitFor { !reader.hasLiveConnectionForTesting }

        let (reqBeforeReturn, reqAfterReturn, bytesMatch) = await withCheckedContinuation {
            (continuation: CheckedContinuation<(Int, Int, Bool), Never>) in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 32 * 1024)
                defer { buf.deallocate() }
                _ = reader.read(into: buf, size: 16 * 1024)
                reader.markOpenPhaseFinished()

                // Seek to anchor A (unaligned, non-EOF, < 2 MiB window), wait for 1 MiB response to finish,
                // then jump to anchor B (spilling A into `recentSeekSpans`).
                let anchorA: Int64 = 18 * 1024 * 1024 + 300 * 1024
                let anchorB: Int64 = 38 * 1024 * 1024 + 300 * 1024
                _ = reader.seek(offset: anchorA, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 16 * 1024)
                let deadlineA = Date().addingTimeInterval(2.0)
                while reader.hasLiveConnectionForTesting && Date() < deadlineA { usleep(2_000) }
                _ = reader.seek(offset: anchorB, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 16 * 1024)
                let deadlineB = Date().addingTimeInterval(2.0)
                while reader.hasLiveConnectionForTesting && Date() < deadlineB { usleep(2_000) }
                let beforeReturn = origin.requests.count

                // Jump back to anchor A: MUST hit `recentSeekSpans` with 0 extra GETs!
                _ = reader.seek(offset: anchorA, whence: SEEK_SET)
                let n = reader.read(into: buf, size: 16 * 1024)
                var ok = n == 16 * 1024
                if ok {
                    for i in 0..<Int(n) {
                        if buf[i] != ThrottledOriginServer.patternByte(at: anchorA + Int64(i)) {
                            ok = false
                            break
                        }
                    }
                }
                let afterReturn = origin.requests.count
                continuation.resume(returning: (beforeReturn, afterReturn, ok))
            }
        }
        #expect(bytesMatch)
        #expect(reqAfterReturn == reqBeforeReturn,
                "Returning to recent small seek span without store must hit recentSeekSpans with 0 extra GETs")
        #expect(origin.peakInflight == 1)
        #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
    }

    @Test("293 KB head-excursion MKV coalesces SeekHead Tags+Cues (>1 MiB before EOF) into 1 EOF GET, grows headSpan, and runs AE#958 once",
          .timeLimit(.minutes(2)))
    func mkvHeadExcursionCoalescesTailGrowsHeadSpanAndSkipsRangeRewind() async throws {
        // Place Cues 1.5 MiB before EOF (> 1 MiB serialNearEOFBackAlignBytes) so coalescing with
        // Tags at EOF - 4 KiB genuinely depends on `SeekHead.firstTrailingObject`.
        let cuesOffset = Self.totalSize - 1536 * 1024
        let tagsOffset = Self.totalSize - 4 * 1024
        let mkvPrefix = Self.makeMKVSeekHeadPrefix(cuesOffset: cuesOffset, tagsOffset: tagsOffset)
        // Deterministically cap GET #1 delivery at 293 KiB until the reader seeks to EOF so step 2
        // MUST reconnect at Cluster 0 rather than accidentally finishing on GET #1.
        let originMaybe = RangeRecordingOrigin(
            totalSize: Self.totalSize, patternedBody: true, prefixOverride: mkvPrefix) { _, attempt in
            attempt == 1 ? .deliverThenWaitForClose(bytes: 293 * 1024) : .fast
        }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/lanxiang.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let reader = AVIOReader(
            url: url,
            label: "lanxiang",
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.02)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()

        let (headAfterOpen, reqAfterCluster0, reqAfterCuePrewarm, reqAfterPlaybackReturn, probesAfterFirst, probesAfterSecond) = await withCheckedContinuation {
            (continuation: CheckedContinuation<(Int, Int, Int, Int, Int, Int), Never>) in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                defer { buf.deallocate() }
                // 1. avformat_open_input reads 293 KiB at byte 0, then jumps to Tags near EOF.
                var got = 0
                while got < 293 * 1024 {
                    let n = reader.read(into: buf, size: Int32(min(64 * 1024, 293 * 1024 - got)))
                    if n <= 0 { break }
                    got += Int(n)
                }
                _ = reader.seek(offset: tagsOffset, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 4 * 1024)

                // 2. find_stream_info returns to 289 KiB (Cluster 0) and reads 1 MiB.
                //    Because GET #1 stopped at 293 KiB, this MUST reconnect (GET #3) and extend `headSpan`.
                _ = reader.seek(offset: 289 * 1024, whence: SEEK_SET)
                var probed = 0
                while probed < 1024 * 1024 {
                    let n = reader.read(into: buf, size: 128 * 1024)
                    if n <= 0 { break }
                    probed += Int(n)
                }
                let headBytes = reader.headSpanBytesForTesting
                let afterCluster0 = origin.requests.count
                let firstProbes = reader.rangeProbesStartedForTesting
                reader.markOpenPhaseFinished()

                // 3. Index pass (cuePrewarm) reads Cues at EOF - 1.5 MiB: MUST hit tailSpan (0 new GETs!).
                reader.beginIndexPass()
                _ = reader.seek(offset: cuesOffset, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 32 * 1024)
                let afterCue = origin.requests.count
                reader.endIndexPass()

                // 4. Playback starts at 289 KiB: served from retained headSpan + live Cluster-0 stream (0 new GETs!).
                _ = reader.seek(offset: 289 * 1024, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 256 * 1024)
                let afterPlay = origin.requests.count

                // 5. A later seek past headSpan must NOT repeat AE#958 4 KiB rewind once validated.
                _ = reader.seek(offset: Int64(headBytes), whence: SEEK_SET)
                _ = reader.read(into: buf, size: 64 * 1024)
                let secondProbes = reader.rangeProbesStartedForTesting
                continuation.resume(returning: (headBytes, afterCluster0, afterCue, afterPlay, firstProbes, secondProbes))
            }
        }
        #expect(headAfterOpen >= 1024 * 1024, "headSpan must keep growing past 293 KiB during openPhaseActive, got \(headAfterOpen)")
        #expect(reqAfterCluster0 == 3, "Expected deterministic 3 GETs (0-, SeekHead EOF, Cluster-0), got \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(probesAfterFirst == 1, "AE#958 must verify Range honesty once on first reconnect")
        #expect(probesAfterSecond == 1, "AE#958 must not repeat 4 KiB rewind after rangeHonestyVerified latches")
        #expect(reqAfterCuePrewarm == reqAfterCluster0,
                "cuePrewarm Cues read at EOF-1.5MiB must hit cached tail from SeekHead-aligned EOF GET with 0 extra GETs: \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(reqAfterPlaybackReturn == reqAfterCluster0,
                "Playback start at Cluster 0 must reuse headSpan/stream with 0 extra GETs: \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(origin.requests.allSatisfy { $0.end == nil }, "All serial held requests must stay open-ended")
        #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
    }

    @Test("cold start MKV uses <= 2 GETs and resumed MKV uses <= 3 open-ended GETs with peak concurrency 1",
          .timeLimit(.minutes(2)))
    func coldAndResumedMkvOpenGetCountsMatchInfuseParity() async throws {
        // Cold start: byte-0 open + 1 EOF Cues pass + playback from byte 0 -> <= 2 GETs.
        do {
            let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, patternedBody: true) { _, _ in .fast }
            let origin = try #require(originMaybe)
            defer { origin.stop() }
            let url = URL(string: "http://127.0.0.1:\(origin.port)/cold-mkv.mkv")!
            OriginRequestBudget.shared.setHostLimit(1, for: url)
            defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

            let store = SourceByteStore.forSession(url: url, memoryBudgetBytes: 32 * 1024 * 1024)
            let reader = AVIOReader(url: url, label: "cold-mkv", connStallTimeout: 2.0,
                                    heldConnection: true, backoffScale: 0.02, sourceByteStore: store)
            defer { reader.markClosed(); reader.close(); store.end() }
            reader.playIntentProvider = { true }
            try reader.open()

            let readOK: Bool = await withCheckedContinuation { continuation in
                Thread.detachNewThread {
                    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                    defer { buf.deallocate() }
                    var head = 0
                    while head < 1024 * 1024 {
                        let n = reader.read(into: buf, size: 256 * 1024)
                        if n <= 0 { break }
                        head += Int(n)
                    }
                    reader.markOpenPhaseFinished()
                    reader.beginIndexPass()
                    _ = reader.seek(offset: Self.totalSize - 128 * 1024, whence: SEEK_SET)
                    let cue = reader.read(into: buf, size: 64 * 1024)
                    reader.endIndexPass()
                    _ = reader.seek(offset: 0, whence: SEEK_SET)
                    let play = reader.read(into: buf, size: 256 * 1024)
                    continuation.resume(returning: head == 1024 * 1024 && cue == 64 * 1024 && play == 256 * 1024)
                }
            }
            #expect(readOK)
            #expect(origin.requests.count <= 2,
                    "Cold-start MKV open + Cues + playback start must use <= 2 GETs, got \(origin.requests.map { $0.rawHeader ?? "nil" })")
            #expect(origin.requests.allSatisfy { $0.end == nil })
            #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
        }

        // Resumed MKV (boundsResumedHeadFetch = false): byte-0 open + EOF Cues + resume seek -> <= 3 open-ended GETs.
        do {
            let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, patternedBody: true) { _, _ in .fast }
            let origin = try #require(originMaybe)
            defer { origin.stop() }
            let url = URL(string: "http://127.0.0.1:\(origin.port)/resumed-mkv.mkv")!
            OriginRequestBudget.shared.setHostLimit(1, for: url)
            defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

            let store = SourceByteStore.forSession(url: url, memoryBudgetBytes: 32 * 1024 * 1024)
            let reader = AVIOReader(url: url, label: "resumed-mkv", boundedInitialFetch: nil,
                                    connStallTimeout: 2.0, heldConnection: true, backoffScale: 0.02,
                                    sourceByteStore: store)
            defer { reader.markClosed(); reader.close(); store.end() }
            reader.playIntentProvider = { true }
            try reader.open()

            let readOK: Bool = await withCheckedContinuation { continuation in
                Thread.detachNewThread {
                    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                    defer { buf.deallocate() }
                    let h = reader.read(into: buf, size: 256 * 1024)
                    reader.markOpenPhaseFinished()
                    reader.beginIndexPass()
                    _ = reader.seek(offset: Self.totalSize - 128 * 1024, whence: SEEK_SET)
                    let cue = reader.read(into: buf, size: 64 * 1024)
                    reader.endIndexPass()
                    _ = reader.seek(offset: 32 * 1024 * 1024, whence: SEEK_SET)
                    let res = reader.read(into: buf, size: 256 * 1024)
                    continuation.resume(returning: h == 256 * 1024 && cue == 64 * 1024 && res == 256 * 1024)
                }
            }
            #expect(readOK)
            #expect(origin.requests.count <= 3,
                    "Resumed MKV must use <= 3 GETs, got \(origin.requests.map { $0.rawHeader ?? "nil" })")
            #expect(origin.requests.allSatisfy { $0.end == nil },
                    "Resumed MKV with boundsResumedHeadFetch=false must keep all GETs open-ended")
            #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
        }
    }

    private final class TestClock: @unchecked Sendable {
        private let lock = NSLock()
        private var nanoseconds: UInt64 = 1_000_000_000

        var now: @Sendable () -> DispatchTime {
            { [self] in
                lock.lock(); defer { lock.unlock() }
                return DispatchTime(uptimeNanoseconds: nanoseconds)
            }
        }

        func advance(by seconds: TimeInterval) {
            lock.lock()
            nanoseconds += UInt64(max(0, seconds) * 1_000_000_000)
            lock.unlock()
        }
    }

    @Test("explicit hostLimit=1 is never overcommitted and DV RPU audit keeps peak concurrency == 1",
          .timeLimit(.minutes(2)))
    func serialHostLimitNeverOvercommitsAndDvAuditRespectsSerialCap() async throws {
        // 1. Direct OriginRequestBudget + AVIOReader serial cap enforcement (.learnedOnly never exceeds hostLimit).
        let clock = TestClock()
        let budget = OriginRequestBudget(now: clock.now)
        let capURL = URL(string: "http://127.0.0.1:5244/p/quark/serial-cap.mkv")!
        budget.setHostLimit(1, for: capURL)
        let held = budget.acquire(for: capURL, label: "pump", timeout: 1, overcommit: .learnedOnly)
        #expect(held?.granted == true)
        let second = budget.acquire(for: capURL, label: "side", timeout: 0.05, overcommit: .learnedOnly)
        #expect(second == nil, "Explicit hostLimit=1 must never be overcommitted")
        #expect(budget.snapshot(for: capURL)?.peakInflight == 1)
        budget.release(held)

        // 2. DolbyVisionRecordAudit.rpuProfileOfSource refuses to open a competing connection when a
        //    serial origin's sole slot is already held and no SourceByteStore is shared.
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { _, _ in .fast }
        let origin = try #require(originMaybe)
        defer { origin.stop() }
        let url = URL(string: "http://127.0.0.1:\(origin.port)/dv-p5-audit.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let heldTicket = OriginRequestBudget.shared.acquire(
            for: url, label: "main-pump", timeout: 1, overcommit: .learnedOnly)
        #expect(heldTicket?.granted == true)
        let auditResult = DolbyVisionRecordAudit.rpuProfileOfSource(url: url, extraHeaders: [:])
        #expect(auditResult == nil)
        #expect(origin.requests.isEmpty,
                "DV audit must not open a competing HTTP GET while the serial origin's slot is held")

        // 3. AVIOReader-level `.learnedOnly` contention: opening a competing reader while the sole
        //    serial slot is held must never overcommit onto the origin socket.
        let blockedReader = AVIOReader(
            url: url,
            label: "blocked-reader",
            connStallTimeout: 0.5,
            heldConnection: true,
            sourceOpenPolicy: .init(firstByteTimeout: 0.15, sizeProbeTimeout: 0.15),
            backoffScale: 0.02)
        defer { blockedReader.markClosed(); blockedReader.close() }
        // `pumpSlotWaitSeconds` is 8s; close shortly after open starts so the waiter aborts cleanly
        // without opening any socket.
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) { blockedReader.markClosed() }
        try? blockedReader.open()
        #expect(origin.requests.isEmpty,
                "Competing AVIOReader must never overcommit an explicit hostLimit=1 onto the origin")
        #expect(origin.peakInflight == 0)
        #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
        OriginRequestBudget.shared.release(heldTicket)

        // 4. `DolbyVisionRecordAudit.rpuProfile(peeking:)` + `Demuxer.endInputByteBudget()` on a >300 KiB
        //    multi-frame HEVC MP4 over loopback HTTP: byteBudget=1 genuinely exhausts `AVIOReader`'s read
        //    byte budget past FFmpeg's AVIO buffer, `endInputByteBudget()` clears `pb->error`/`eof_reached`,
        //    zero extra HTTP GETs occur, peakInflight == 1, and `demuxer.readPacket()` reads all packets
        //    past the peeked prefix cleanly from `pb`.
        let largeMP4 = try Self.makeLargeMultiFrameHEVCMP4(minBytes: 320 * 1024)
        #expect(largeMP4.count >= 320 * 1024)
        let mp4OriginMaybe = RangeRecordingOrigin(totalSize: Int64(largeMP4.count), rawBody: largeMP4) { _, _ in .fast }
        let mp4Origin = try #require(mp4OriginMaybe)
        defer { mp4Origin.stop() }
        let mp4URL = URL(string: "http://127.0.0.1:\(mp4Origin.port)/hevc-peek-large.mp4")!
        OriginRequestBudget.shared.setHostLimit(1, for: mp4URL)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: mp4URL) }

        let demuxer = Demuxer()
        defer { demuxer.close() }
        try demuxer.open(url: mp4URL, profile: .playback.withHeldSourceConnection(true))
        let reqBeforePeek = mp4Origin.requests.count
        let videoIdx = demuxer.videoStreamIndex
        #expect(videoIdx >= 0)

        // First prove that `byteBudget: 1` genuinely trips `inputByteBudgetExhausted` past FFmpeg's
        // buffered open prefix, and `endInputByteBudget()` clears latched `pb->error`/`eof_reached`.
        var peekedCount = 0
        demuxer.beginInputByteBudget(1)
        try? demuxer.peekPackets(maxPackets: 256) { _ in
            peekedCount += 1
            return false
        }
        let exhaustedDuringPeek = demuxer.inputByteBudgetExhausted
        demuxer.endInputByteBudget()
        #expect(exhaustedDuringPeek,
                "Large >320 KiB MP4 must genuinely trip inputByteBudgetExhausted during byteBudget=1 peek")
        #expect(peekedCount < 100, "Byte budget must stop peek well before reading all frames (peeked \(peekedCount))")

        // Also run `DolbyVisionRecordAudit.rpuProfile(peeking:)` with byteBudget=1 on the open demuxer.
        _ = DolbyVisionRecordAudit.rpuProfile(
            peeking: demuxer, videoStreamIndex: videoIdx, packetBudget: 256, byteBudget: 1)
        #expect(mp4Origin.requests.count == reqBeforePeek,
                "rpuProfile(peeking:) must open zero extra HTTP GETs")
        #expect(mp4Origin.peakInflight == 1)

        // Read past ALL peeked packets directly from `pb` to prove `endInputByteBudget()` cleared
        // `pb->error` / `pb->eof_reached`.
        var totalPacketsRead = 0
        while let pkt = try demuxer.readPacket() {
            var owned: UnsafeMutablePointer<AVPacket>? = pkt
            totalPacketsRead += 1
            av_packet_free(&owned)
        }
        #expect(totalPacketsRead > peekedCount + 20,
                "Demuxer must read well past peeked packets (\(peekedCount)) after endInputByteBudget(), got \(totalPacketsRead)")
    }

    /// Remuxes `ProbeTestFixtures.hdr10Plus()` into a valid >`minBytes` multi-frame HEVC MP4 so
    /// FFmpeg cannot satisfy a packet walk from its initial open AVIO buffer alone.
    private static func makeLargeMultiFrameHEVCMP4(minBytes: Int) throws -> Data {
        let src = Demuxer()
        defer { src.close() }
        try src.open(reader: DataIOReader(data: try ProbeTestFixtures.hdr10Plus()), formatHint: "mp4")
        let srcStream = try #require(src.stream(at: src.videoStreamIndex))
        var template: UnsafeMutablePointer<AVPacket>? = try src.readPacket()
        defer { if template != nil { av_packet_free(&template) } }
        let basePkt = try #require(template)

        // Pad each synthetic packet payload to ~4 KiB (preserving valid NAL prefix) so 100 frames
        // exceed 400 KiB (> 256 KiB AVIO read buffer) while staying fast to mux in memory.
        let frameSize = max(Int(basePkt.pointee.size), 4096)
        let frameCount = max(100, (minBytes / frameSize) + 20)

        var output: UnsafeMutablePointer<AVFormatContext>?
        try #require(avformat_alloc_output_context2(&output, nil, "mp4", nil) >= 0)
        let ctx = try #require(output)
        defer { avformat_free_context(ctx) }

        var io: UnsafeMutablePointer<AVIOContext>?
        try #require(avio_open_dyn_buf(&io) >= 0)
        let buffer = try #require(io)
        ctx.pointee.pb = buffer
        var bytes: UnsafeMutablePointer<UInt8>?
        var closed = false
        defer {
            if !closed { _ = avio_close_dyn_buf(buffer, &bytes) }
            av_free(bytes)
        }

        let dstStream = try #require(avformat_new_stream(ctx, nil))
        try #require(avcodec_parameters_copy(dstStream.pointee.codecpar, srcStream.pointee.codecpar) >= 0)
        dstStream.pointee.time_base = AVRational(num: 1, den: 24)
        try #require(avformat_write_header(ctx, nil) >= 0)

        var payload = [UInt8](repeating: 0, count: frameSize)
        if let baseData = basePkt.pointee.data, basePkt.pointee.size > 0 {
            memcpy(&payload, baseData, Int(basePkt.pointee.size))
        }
        let step = av_rescale_q(1, AVRational(num: 1, den: 24), dstStream.pointee.time_base)
        for i in 0..<frameCount {
            var pkt: UnsafeMutablePointer<AVPacket>? = av_packet_alloc()
            defer { av_packet_free(&pkt) }
            let p = try #require(pkt)
            try #require(av_new_packet(p, Int32(payload.count)) >= 0)
            payload.withUnsafeBytes { raw in
                _ = memcpy(p.pointee.data, raw.baseAddress, payload.count)
            }
            p.pointee.stream_index = 0
            p.pointee.pts = Int64(i) * step
            p.pointee.dts = Int64(i) * step
            p.pointee.duration = step
            p.pointee.flags = i == 0 ? AV_PKT_FLAG_KEY : 0
            try #require(av_interleaved_write_frame(ctx, p) >= 0)
        }
        try #require(av_write_trailer(ctx) >= 0)
        let count = avio_close_dyn_buf(buffer, &bytes)
        closed = true
        ctx.pointee.pb = nil
        try #require(count > 0)
        return Data(bytes: try #require(bytes), count: Int(count))
    }

    @Test("OriginRequestBudget throttle & VOD burst pacer arm without HTTP 429/503, never self-rearm, and block refunds across noteThrottle")
    func originBudgetThrottleAndBurstPacingWithout429() async throws {
        let clock = TestClock()
        let budget = OriginRequestBudget(now: clock.now)
        let throttleURL = URL(string: "http://127.0.0.1:5244/p/quark/throttled.mkv")!
        budget.setHostLimit(1, for: throttleURL)

        // Explicit throttle (e.g. slow 206 or consecutive mid-stream drops) arms pacing without
        // fabricating HTTP refusals.
        budget.noteThrottle(for: throttleURL, quietSeconds: 2.0)
        #expect(budget.isPaced(throttleURL))
        #expect(budget.snapshot(for: throttleURL)?.refusals == 0)
        #expect(!budget.refusedRecently(throttleURL, within: 60))
        #expect(budget.tryAcquire(for: throttleURL, label: "probe") == nil)

        clock.advance(by: 61)
        #expect(!budget.isPaced(throttleURL), "Throttle pacer must disarm after 60s quiet window")

        // VOD burst guard (`paceSerialBurst: true`): 1..4 opens pass unpaced, 5th within 4s arms pacing.
        let burstURL = URL(string: "http://127.0.0.1:5244/p/quark/burst.rmvb")!
        budget.setHostLimit(1, for: burstURL)
        for i in 1...4 {
            let t = budget.acquire(for: burstURL, label: "open-\(i)", timeout: 0.1,
                                   overcommit: .learnedOnly, paceSerialBurst: true)
            #expect(t?.granted == true)
            budget.release(t)
            #expect(!budget.isPaced(burstURL), "Normal 1..4 opens must remain unpaced (at \(i))")
        }
        let fifth = budget.acquire(for: burstURL, label: "open-5", timeout: 0.1,
                                   overcommit: .learnedOnly, paceSerialBurst: true)
        #expect(fifth?.granted == true)
        budget.release(fifth)
        #expect(budget.isPaced(burstURL), "5th rapid VOD open inside 4s must arm pacing automatically")
        #expect(budget.snapshot(for: burstURL)?.refusals == 0)

        // Already-paced grants must NOT self-rearm burst pacing: advance past quiet + refill tokens,
        // issue 6 paced grants, then advance to 61s from the original arm and verify clean disarm.
        clock.advance(by: 10)
        for i in 1...5 {
            let t = budget.acquire(for: burstURL, label: "paced-\(i)", timeout: 0.1,
                                   overcommit: .learnedOnly, paceSerialBurst: true)
            #expect(t?.granted == true)
            budget.release(t)
            clock.advance(by: 2.5)
        }
        // Total elapsed since original burst arm: 10 + 5*2.5 = 22.5s. Advance 38.5s -> 61s total
        // (while only 38.5s since last paced grant). If paced grants had self-rearmed, isPaced would stay true.
        clock.advance(by: 38.5)
        #expect(!budget.isPaced(burstURL), "Paced grants must not self-rearm burst pacing")

        // Token refund across `noteThrottle()` must be blocked by `pacerArmEpoch`:
        // arm throttle, advance so a token refills, hold the sole slot so a second caller consumes
        // the pacer token and parks on the concurrency slot, then call `noteThrottle()` before the
        // second caller aborts — no token may be refunded into the freshly-armed throttle window.
        let refundURL = URL(string: "http://127.0.0.1:5244/p/quark/refund-epoch.mkv")!
        budget.setHostLimit(1, for: refundURL)
        budget.noteThrottle(for: refundURL, quietSeconds: 2.0)
        clock.advance(by: 5.0) // quiet passed + 1 token refilled
        let holder = budget.acquire(for: refundURL, label: "holder", timeout: 0.1, overcommit: .never)
        #expect(holder?.granted == true)
        clock.advance(by: 2.5) // refill 1 token for the waiter
        let abort = OriginRequestBudget.AbortSignal()
        let waiterTask = Task.detached {
            let res = budget.acquire(for: refundURL, label: "waiter", timeout: 2.0,
                                     overcommit: .never, abortSignal: abort)
            #expect(res == nil)
        }
        // Wait briefly for waiter to consume the pacer token and park on the concurrency slot,
        // then arm `noteThrottle(quietSeconds: 0.5)` (bumping `pacerArmEpoch`) and abort the waiter.
        // At 0.51s elapsed (just past quiet), natural refill is 0.51 * 0.5 = 0.255 (< 1 token), so
        // `tryAcquire` can only succeed if the aborted waiter erroneously refunded its pre-throttle token.
        try await Task.sleep(for: .milliseconds(50))
        budget.noteThrottle(for: refundURL, quietSeconds: 0.5)
        abort.abort()
        await waiterTask.value
        budget.release(holder)
        clock.advance(by: 0.51)
        #expect(budget.tryAcquire(for: refundURL, label: "post-abort") == nil,
                "Aborted waiter must not refund a pacer token across noteThrottle()")
    }

    @Test("slow-206 throttle arms on sustained slow active pull and never false-arms on a parked healthy connection",
          .timeLimit(.minutes(2)))
    func slow206ThrottleArmsOnActivePullAndIgnoresParkedConnection() async throws {
        // 1. Control: healthy fast origin fills window, parks for >2.2s, then drains 640 KiB -> NOT paced!
        do {
            let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { _, _ in .fast }
            let origin = try #require(originMaybe)
            defer { origin.stop() }
            let url = URL(string: "http://127.0.0.1:\(origin.port)/parked-healthy.mkv")!
            OriginRequestBudget.shared.setHostLimit(1, for: url)
            defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

            let reader = AVIOReader(
                url: url, label: "parked-healthy", connStallTimeout: 5.0,
                heldConnection: true, backoffScale: 0.02)
            defer { reader.markClosed(); reader.close() }
            reader.playIntentProvider = { true }
            try reader.open()

            // Let window fill and park for 2.3s (> slowDeliveryMinSeconds = 2.0s), then read 640 KiB.
            try await Task.sleep(for: .milliseconds(2300))
            let readOK: Bool = await withCheckedContinuation { continuation in
                Thread.detachNewThread {
                    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 128 * 1024)
                    defer { buf.deallocate() }
                    var got = 0
                    while got < 640 * 1024 {
                        let n = reader.read(into: buf, size: 128 * 1024)
                        if n <= 0 { break }
                        got += Int(n)
                    }
                    continuation.resume(returning: got == 640 * 1024)
                }
            }
            #expect(readOK)
            #expect(!OriginRequestBudget.shared.isPaced(url),
                    "Wall-clock park duration on a healthy fast origin must never false-arm noteThrottle")
            #expect(origin.peakInflight == 1)
        }

        // 2. Actively pulling a genuinely throttled ~200 KB/s stream (< 350 KB/s) for >2s / >=512 KiB
        //    MUST arm `isPaced` without fabricating HTTP 429/503 refusals.
        do {
            let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { _, _ in
                .burstThenDrip(burstBytes: 0, dripBytes: 32 * 1024, everyUs: 160_000)
            }
            let origin = try #require(originMaybe)
            defer { origin.stop() }
            let url = URL(string: "http://127.0.0.1:\(origin.port)/throttled-active.mkv")!
            OriginRequestBudget.shared.setHostLimit(1, for: url)
            defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

            let reader = AVIOReader(
                url: url, label: "throttled-active", connStallTimeout: 5.0,
                heldConnection: true, backoffScale: 0.02)
            defer { reader.markClosed(); reader.close() }
            reader.playIntentProvider = { true }
            try reader.open()

            let readOK: Bool = await withCheckedContinuation { continuation in
                Thread.detachNewThread {
                    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 64 * 1024)
                    defer { buf.deallocate() }
                    var got = 0
                    let target = 640 * 1024
                    while got < target {
                        let n = reader.read(into: buf, size: Int32(min(64 * 1024, target - got)))
                        if n <= 0 { break }
                        got += Int(n)
                    }
                    continuation.resume(returning: got == target)
                }
            }
            #expect(readOK)
            #expect(OriginRequestBudget.shared.isPaced(url),
                    "Sustained ~200 KB/s active pull (>2s, >=512 KiB) must arm OriginRequestBudget pacing")
            #expect(OriginRequestBudget.shared.snapshot(for: url)?.refusals == 0)
            #expect(origin.peakInflight == 1)
        }
    }

    @Test("server-capped 206 chunks refill cleanly with 0 backoff while unplanned mid-stream drops back off exponentially",
          .timeLimit(.minutes(2)))
    func serverCapped206RefillsWithoutBackoff() async throws {
        // Server cleanly caps open-ended 206 responses to 600 KiB via Content-Range on attempts 1-2,
        // then delivers fast on attempt 3.
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, patternedBody: true) { _, attempt in
            attempt <= 2 ? .serverCapped206(maxBytes: 600 * 1024) : .fast
        }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/capped-206.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let reader = AVIOReader(
            url: url,
            label: "capped-206",
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.25)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()

        let started = DispatchTime.now()
        let totalRead: Int = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 128 * 1024)
                defer { buf.deallocate() }
                var got = 0
                let target = 1536 * 1024
                while got < target {
                    let n = reader.read(into: buf, size: Int32(min(128 * 1024, target - got)))
                    if n <= 0 { break }
                    got += Int(n)
                }
                continuation.resume(returning: got)
            }
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000_000
        #expect(totalRead == 1536 * 1024)
        #expect(origin.requests.count == 3)
        #expect(elapsed < 0.45,
                "Clean server-capped 206 chunks must refill without exponential backoff (took \(elapsed)s)")
        #expect(!OriginRequestBudget.shared.isPaced(url),
                "Clean server-capped 206 chunks must not arm throttle pacing")
        #expect(origin.peakInflight == 1)
    }

    @Test("VOD unplanned mid-stream drops apply bounded exponential backoff instead of 0ms seekReconnect",
          .timeLimit(.minutes(2)))
    func vodUnplannedMidStreamDropsApplyExponentialBackoff() async throws {
        // First 2 requests deliver 600 KiB (>= 512 KiB minReconnectProgress) then drop TCP mid-stream;
        // 3rd request delivers fast so the read finishes cleanly.
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, patternedBody: true) { _, attempt in
            attempt <= 2 ? .dropMidStream(afterBytes: 600 * 1024) : .fast
        }
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/drop-backoff.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        // backoffScale = 0.25 -> streak 1 = 0.25s, streak 2 = 0.50s -> total backoff >= 0.65s
        // (whereas the old 0ms seekReconnect path finished all 3 requests in < 0.05s).
        let reader = AVIOReader(
            url: url,
            label: "drop-backoff",
            connStallTimeout: 2.0,
            heldConnection: true,
            backoffScale: 0.25)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()

        let started = DispatchTime.now()
        let totalRead: Int = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 128 * 1024)
                defer { buf.deallocate() }
                var got = 0
                let target = 1536 * 1024
                while got < target {
                    let n = reader.read(into: buf, size: Int32(min(128 * 1024, target - got)))
                    if n <= 0 { break }
                    got += Int(n)
                }
                continuation.resume(returning: got)
            }
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000_000
        #expect(totalRead == 1536 * 1024)
        #expect(origin.requests.count == 3)
        #expect(elapsed >= 0.55,
                "Two unplanned mid-stream VOD drops must back off exponentially (expected >= 0.55s, took \(elapsed)s)")
        #expect(OriginRequestBudget.shared.isPaced(url),
                "Consecutive unplanned drops on a serial origin must arm throttle pacing")
        #expect(origin.peakInflight == 1)
    }

    @Test("held serial origin open fallback resolves size via bytes=0-1 and never issues HEAD requests",
          .timeLimit(.minutes(2)))
    func heldSerialOriginNeverIssuesHeadOnSizeFallback() async throws {
        // Answer 200 without Content-Length for ALL open-ended `bytes=0-` requests (forcing
        // `probeFileSize()` past `bytes=0-` into the fallback ladder), and answer 206 ONLY on
        // bounded probes (`bytes=0-1` / `bytes=1-1`).
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize, modeForRange: { start, end, _ in
            (start == 0 && end == nil) ? .status200NoLength : .fast
        })
        let origin = try #require(originMaybe)
        defer { origin.stop() }

        let url = URL(string: "http://127.0.0.1:\(origin.port)/no-head.mkv")!
        OriginRequestBudget.shared.setHostLimit(1, for: url)
        defer { OriginRequestBudget.shared.setHostLimit(nil, for: url) }

        let reader = AVIOReader(
            url: url,
            label: "no-head",
            connStallTimeout: 2.0,
            heldConnection: true,
            sourceOpenPolicy: .init(firstByteTimeout: 1.0, sizeProbeTimeout: 2.0),
            backoffScale: 0.02)
        defer { reader.markClosed(); reader.close() }
        reader.playIntentProvider = { true }
        try reader.open()

        #expect(reader.resolvedByteSize == Self.totalSize,
                "Fallback probe must resolve exact fileSize via bytes=0-1 without HEAD")
        #expect(origin.requests.contains { $0.rawHeader == "bytes=0-1" },
                "Expected bytes=0-1 fallback probe, saw \(origin.requests.map { "\($0.method) \($0.rawHeader ?? "nil")" })")
        #expect(origin.requests.allSatisfy { $0.method != "HEAD" },
                "Held serial origin must never send HEAD (triggers Quark file/download on AList /p/quark): \(origin.requests.map(\.method))")
        #expect(origin.peakInflight == 1)
    }
}
