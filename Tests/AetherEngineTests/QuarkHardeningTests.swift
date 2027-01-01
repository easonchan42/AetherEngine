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
        private let modeFor: @Sendable (_ start: Int64, _ attempt: Int) -> Mode
        private let lock = NSLock()
        private var _stopped = false
        private var _fds: [Int32] = []
        private var _requests: [RecordedRange] = []
        private var _inflight = 0
        private var _peakInflight = 0

        init?(totalSize: Int64,
              patternedBody: Bool = false,
              prefixOverride: Data? = nil,
              modeFor: @escaping @Sendable (_ start: Int64, _ attempt: Int) -> Mode) {
            guard let listener = LoopbackListener() else { return nil }
            self.listener = listener
            self.port = listener.port
            self.totalSize = totalSize
            self.patternedBody = patternedBody
            self.prefixOverride = prefixOverride
            self.modeFor = modeFor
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

            let mode = modeFor(start, attempt)
            if case .status200NoLength = mode {
                let header = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                _ = writeAll(fd, Array(header.utf8))
                return false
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
            case .fast:
                while sent < length {
                    if stopped { return false }
                    let n = Int(min(Int64(chunkCap), length - sent))
                    guard writeAll(fd, fillSlice(start + sent, n)) else { return false }
                    sent += Int64(n)
                }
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
                    let now = DispatchTime.now().uptimeNanoseconds
                    if due > now { usleep(useconds_t((due - now) / 1000)) }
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

        let (reqAfterMidSeek, reqAfterBackProbes, allBytesMatched) = await withCheckedContinuation {
            (continuation: CheckedContinuation<(Int, Int, Bool), Never>) in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 64 * 1024)
                defer { buf.deallocate() }
                // Open header read at byte 0.
                _ = reader.read(into: buf, size: 64 * 1024)
                // Jump mid-file (simulating RMVB INDX / container seek) — 1 cushioned GET.
                let anchor: Int64 = 30 * 1024 * 1024 + 700 * 1024
                _ = reader.seek(offset: anchor, whence: SEEK_SET)
                let first = reader.read(into: buf, size: 16 * 1024)
                var ok = first == 16 * 1024
                let afterMid = origin.requests.count

                // Rapid backward probes: -1 B, -16 KiB, -128 KiB, -256 KiB, -512 KiB.
                for delta: Int64 in [1, 16 * 1024, 128 * 1024, 256 * 1024, 512 * 1024] {
                    let pos = anchor - delta
                    _ = reader.seek(offset: pos, whence: SEEK_SET)
                    let want = min(4096, Int(delta))
                    let n = reader.read(into: buf, size: Int32(want))
                    if n != want { ok = false; break }
                    for i in 0..<Int(n) {
                        if buf[i] != ThrottledOriginServer.patternByte(at: pos + Int64(i)) {
                            ok = false
                            break
                        }
                    }
                }
                let afterProbes = origin.requests.count
                continuation.resume(returning: (afterMid, afterProbes, ok))
            }
        }
        #expect(allBytesMatched, "Backward micro-seek reads must return exact pattern bytes")
        #expect(reqAfterMidSeek == 2, "Expected 1 open GET + 1 cushioned mid-file GET, got \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(reqAfterBackProbes == reqAfterMidSeek,
                "1B/16KiB/128KiB/256KiB/512KiB backward probes must cost 0 extra GETs, got \(origin.requests.map { $0.rawHeader ?? "nil" })")
        #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
    }

    @Test("293 KB head-excursion MKV coalesces SeekHead Tags+Cues into 1 EOF GET, grows headSpan, and skips AE#958 4 KiB rewind",
          .timeLimit(.minutes(2)))
    func mkvHeadExcursionCoalescesTailGrowsHeadSpanAndSkipsRangeRewind() async throws {
        let cuesOffset = Self.totalSize - 180 * 1024
        let tagsOffset = Self.totalSize - 4 * 1024
        let mkvPrefix = Self.makeMKVSeekHeadPrefix(cuesOffset: cuesOffset, tagsOffset: tagsOffset)
        let originMaybe = RangeRecordingOrigin(
            totalSize: Self.totalSize, patternedBody: true, prefixOverride: mkvPrefix) { _, _ in .fast }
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

        let (headAfterOpen, reqAfterCluster0, reqAfterCuePrewarm, reqAfterPlaybackReturn) = await withCheckedContinuation {
            (continuation: CheckedContinuation<(Int, Int, Int, Int), Never>) in
            Thread.detachNewThread {
                let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 256 * 1024)
                defer { buf.deallocate() }
                // 1. avformat_open_input reads ~293 KiB at byte 0, then jumps to Tags near EOF.
                var got = 0
                while got < 293 * 1024 {
                    let n = reader.read(into: buf, size: Int32(min(64 * 1024, 293 * 1024 - got)))
                    if n <= 0 { break }
                    got += Int(n)
                }
                _ = reader.seek(offset: tagsOffset, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 4 * 1024)

                // 2. find_stream_info returns to ~289 KiB (Cluster 0) and reads 1 MiB.
                _ = reader.seek(offset: 289 * 1024, whence: SEEK_SET)
                var probed = 0
                while probed < 1024 * 1024 {
                    let n = reader.read(into: buf, size: 128 * 1024)
                    if n <= 0 { break }
                    probed += Int(n)
                }
                let headBytes = reader.headSpanBytesForTesting
                let afterCluster0 = origin.requests.count
                reader.markOpenPhaseFinished()

                // 3. Index pass (cuePrewarm) reads Cues at EOF - 180 KiB: MUST hit tailSpan (0 new GETs!).
                reader.beginIndexPass()
                _ = reader.seek(offset: cuesOffset, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 32 * 1024)
                let afterCue = origin.requests.count
                reader.endIndexPass()

                // 4. Playback starts at 289 KiB: served from retained headSpan + live Cluster-0 stream (0 new GETs!).
                _ = reader.seek(offset: 289 * 1024, whence: SEEK_SET)
                _ = reader.read(into: buf, size: 256 * 1024)
                let afterPlay = origin.requests.count
                continuation.resume(returning: (headBytes, afterCluster0, afterCue, afterPlay))
            }
        }
        #expect(headAfterOpen >= 1024 * 1024, "headSpan must keep growing past 293 KiB during openPhaseActive, got \(headAfterOpen)")
        #expect(reader.rangeProbesStartedForTesting == 0, "Held serial origin must skip AE#958 4 KiB rewind")
        #expect(reqAfterCuePrewarm == reqAfterCluster0,
                "cuePrewarm Cues read must hit cached tail from the Tags EOF GET with 0 extra GETs: \(origin.requests.map { $0.rawHeader ?? "nil" })")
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
        defer { OriginRequestBudget.shared.release(heldTicket) }
        #expect(heldTicket?.granted == true)
        let auditResult = DolbyVisionRecordAudit.rpuProfileOfSource(url: url, extraHeaders: [:])
        #expect(auditResult == nil)
        #expect(origin.requests.isEmpty,
                "DV audit must not open a competing HTTP GET while the serial origin's slot is held")
        #expect(OriginRequestBudget.shared.snapshot(for: url)?.peakInflight == 1)
    }

    @Test("OriginRequestBudget throttle & VOD burst pacer arm without HTTP 429/503 and disarm after quiet window")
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
    }

    @Test("held serial origin open fallback never issues HEAD requests",
          .timeLimit(.minutes(2)))
    func heldSerialOriginNeverIssuesHeadOnSizeFallback() async throws {
        // Answer 200 without Content-Length on the first open request (forcing resolveInitialFileSize),
        // then serve 206 with Content-Range on the GET Range fallback.
        let originMaybe = RangeRecordingOrigin(totalSize: Self.totalSize) { _, attempt in
            attempt == 1 ? .status200NoLength : .fast
        }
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
        try? reader.open()

        #expect(origin.requests.allSatisfy { $0.method != "HEAD" },
                "Held serial origin must never send HEAD (triggers Quark file/download on AList /p/quark): \(origin.requests.map(\.method))")
        #expect(origin.peakInflight <= 1)
    }
}
