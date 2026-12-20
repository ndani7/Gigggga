//
//  CameraSupport.swift
//  gecko
//
//  Camera session ownership, frame counting / preview-surface capture,
//  and the raw frame decoder for the Dump Preview Frame proof.
//  Split out of ContentView.swift to cut its type-check time.
//

import SwiftUI
import AVFoundation
import UIKit
import Combine

// MARK: - Results store for the camera-tools results sheet
//
// The sheet is hosted at ContentView's root, NOT inside the List row that
// hosts CameraToolsView's buttons. A sheet anchored in List row content is
// torn down the instant the row's state flips (ioScanRunning going false
// hides the ProgressViews + re-enables the buttons exactly when the sheet
// opens) — the List reuses the row cell, killing the presentation anchor
// and resetting @State. Symptom: the results window flashed open then
// auto-closed after ~0.2s. Hosting the sheet on the stable root anchor
// with the data in this store removes the failure mode entirely.
final class CameraResultsStore: ObservableObject {
    static let shared = CameraResultsStore()
    @Published var showResults = false
    @Published var log: [String] = []
    @Published var surfaces: [(index: UInt32, kobject: String, className: String, dims: String, format: String, backing: String)] = []
    @Published var dumpImage: UIImage? = nil
    @Published var dumpImage2: UIImage? = nil   // 12-bit RAW12 luma decode
    @Published var dumpImage3: UIImage? = nil   // userspace decode of the pinned buffer
    @Published var fullDumpURLs: [URL] = []     // raw full-surface dump files (shareable)
    // R28 remote API: one-tap run state lives here because the remote trigger
    // must fire while CameraToolsView is behind a lazy NavigationLink —
    // view-hosted state/receivers don't exist until the user navigates there.
    @Published var oneTapRunning = false
    @Published var oneTapRuns = 0
}

// MARK: - Userspace pinned-buffer decode

func fourccString(_ v: UInt32) -> String {
    let chars = [UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF),
                 UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    return String(bytes: chars, encoding: .ascii)
        ?? String(format: "0x%08x", v)
}

// Decode the pinned CVPixelBuffer ENTIRELY from userspace, and log the
// buffer's own truth: OSType, dimensions, per-plane bpr, first-16-byte hex.
// If this shows the scene while the kernel dump shows noise, the kernel-side
// backing mapping/offset is wrong — not the pixel format.
func decodeUserspacePinned(pb: CVPixelBuffer) -> (UIImage?, String, Data?) {
    let fmt = CVPixelBufferGetPixelFormatType(pb)
    let w = CVPixelBufferGetWidth(pb)
    let h = CVPixelBufferGetHeight(pb)
    let planes = CVPixelBufferGetPlaneCount(pb)
    var log = "userspace pb: fmt=\(fourccString(fmt)) w=\(w) h=\(h) planes=\(planes)"

    CVPixelBufferLockBaseAddress(pb, .readOnly)
    defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

    let planeBpr: (Int) -> Int = { p in
        planes > 0 ? CVPixelBufferGetBytesPerRowOfPlane(pb, p)
                   : CVPixelBufferGetBytesPerRow(pb)
    }
    let planeAddr: (Int) -> UnsafeMutableRawPointer? = { p in
        planes > 0 ? CVPixelBufferGetBaseAddressOfPlane(pb, p)
                   : CVPixelBufferGetBaseAddress(pb)
    }

    var plane0Prefix: Data? = nil
    for p in 0..<max(planes, 1) {
        let bpr = planeBpr(p)
        log += " | p\(p) bpr=\(bpr)"
        if let addr = planeAddr(p) {
            let bytes = addr.assumingMemoryBound(to: UInt8.self)
            let hex = (0..<min(16, bpr))
                .map { String(format: "%02x", bytes[$0]) }
                .joined(separator: " ")
            log += " hex=\(hex)"
            if p == 0 {
                plane0Prefix = Data(bytes: bytes, count: min(32, bpr))
            }
        } else {
            log += " hex=(null addr)"
        }
    }

    let bpr0 = planeBpr(0)
    let ybytes = bpr0 * h
    var data = Data()
    if let a0 = planeAddr(0) {
        data.append(UnsafeBufferPointer(
            start: a0.assumingMemoryBound(to: UInt8.self), count: ybytes))
    }
    var uvbytes = 0
    if planes > 1 {
        uvbytes = planeBpr(1) * (h / 2)
        if let a1 = planeAddr(1) {
            data.append(UnsafeBufferPointer(
                start: a1.assumingMemoryBound(to: UInt8.self), count: uvbytes))
        }
    }
    let geom = String(format: "%d %d %d %08x %d %d", w, h, bpr0, fmt, ybytes, uvbytes)
    return (decodeFrame(data: data, geom: geom), log, plane0Prefix)
}

// MARK: - Frame decoder (Dump Preview Frame)

// Decode the raw backing dump. Handles BGRA, packed UYVY ('yuvs'), and
// NV12 ('420v'/'420f': Y plane + interleaved CbCr plane).
func decodeFrame(data: Data, geom: String) -> UIImage? {
    let parts = geom.split(separator: " ")
    guard parts.count >= 5,
          let w = Int(parts[0]), let h = Int(parts[1]),
          let bpr = Int(parts[2]), bpr > 0, w > 0, h > 0,
          let fmt = UInt32(parts[3], radix: 16) else { return nil }
    let ybytes  = Int(parts[4]) ?? 0

    let rows = min(h, data.count / bpr)
    guard rows > 0 else { return nil }

    if (fmt == 0x34323076 || fmt == 0x34323066) {   // '420v'/'420f'
        // Luma-only grayscale — decisive layout test. If the scene shows
        // in B/W, the Y plane is at offset 0 with 8-bit pixels; any color
        // work can then build on that. If it's noise, the buffer isn't
        // 8-bit luma (12-bit packed or wrong offset).
        let rowsY = min(h, ybytes / bpr)
        guard rowsY > 0, ybytes <= data.count else { return nil }
        let gray = malloc(w * rowsY)!
        defer { free(gray) }
        data.withUnsafeBytes { src in
            let base = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let d = gray.assumingMemoryBound(to: UInt8.self)
            for y in 0..<rowsY {
                let srowY = base + y * bpr
                let drow = d + y * w
                for x in 0..<w { drow[x] = srowY[x] }
            }
        }
        let provider = CGDataProvider(data: Data(bytes: gray, count: w * rowsY) as CFData)!
        guard let img = CGImage(width: w, height: rowsY, bitsPerComponent: 8,
                                bitsPerPixel: 8, bytesPerRow: w,
                                space: CGColorSpaceCreateDeviceGray(),
                                bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
                                provider: provider, decode: nil,
                                shouldInterpolate: false, intent: .defaultIntent) else { return nil }
        return UIImage(cgImage: img)
    }

    let rgb = malloc(w * rows * 4)!
    defer { free(rgb) }

    if fmt == 0x26424741 || fmt == 0x42475241 {   // '&BGA' / 'BGRA'
        data.withUnsafeBytes { src in
            let s = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let d = rgb.assumingMemoryBound(to: UInt8.self)
            for y in 0..<rows {
                let srow = s + y * bpr
                let drow = d + y * w * 4
                for x in 0..<w {
                    drow[x*4+0] = srow[x*4+2]  // R
                    drow[x*4+1] = srow[x*4+1]  // G
                    drow[x*4+2] = srow[x*4+0]  // B
                    drow[x*4+3] = 255
                }
            }
        }
    } else if fmt == 0x79757673 && w % 2 == 0 {   // 'yuvs' packed UYVY
        data.withUnsafeBytes { src in
            let s = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let d = rgb.assumingMemoryBound(to: UInt8.self)
            func px(_ yy: Int32, _ uu: Int32, _ vv: Int32) -> (UInt8, UInt8, UInt8) {
                var r = yy + ((vv - 128) * 359) >> 8
                var g = yy - (((uu - 128) * 88 + (vv - 128) * 183) >> 8)
                var b = yy + ((uu - 128) * 454) >> 8
                r = max(0, min(255, r)); g = max(0, min(255, g)); b = max(0, min(255, b))
                return (UInt8(r), UInt8(g), UInt8(b))
            }
            for y in 0..<rows {
                let srow = s + y * bpr
                let drow = d + y * w * 4
                for x in stride(from: 0, to: w, by: 2) {
                    let u  = Int32(srow[x*2+0])
                    let y0 = Int32(srow[x*2+1])
                    let v  = Int32(srow[x*2+2])
                    let y1 = Int32(srow[x*2+3])
                    let (r0, g0, b0) = px(y0, u, v)
                    let (r1, g1, b1) = px(y1, u, v)
                    drow[x*4+0] = r0; drow[x*4+1] = g0; drow[x*4+2] = b0; drow[x*4+3] = 255
                    drow[x*4+4] = r1; drow[x*4+5] = g1; drow[x*4+6] = b1; drow[x*4+7] = 255
                }
            }
        }
    } else {
        return nil
    }

    let provider = CGDataProvider(data: Data(bytes: rgb, count: w * rows * 4) as CFData)!
    guard let img = CGImage(width: w, height: rows, bitsPerComponent: 8,
                            bitsPerPixel: 32, bytesPerRow: w * 4,
                            space: CGColorSpaceCreateDeviceRGB(),
                            bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.noneSkipLast.rawValue),
                            provider: provider, decode: nil,
                            shouldInterpolate: false, intent: .defaultIntent) else { return nil }
    return UIImage(cgImage: img)
}

// RAW12 packed: two pixels per 3 bytes — b0 = p0[7:0], b1 = p0[11:8] | p1[3:0]<<4, b2 = p1[11:4].
// bpr=2904 for 1920px ⇒ 1920*1.5+24 — the row size says 12-bit packed,
// which is why the 8-bit luma decode renders as noise instead of the scene.
func decode12BitLuma(data: Data, geom: String) -> UIImage? {
    let parts = geom.split(separator: " ")
    guard parts.count >= 5,
          let w = Int(parts[0]), let h = Int(parts[1]),
          let bpr = Int(parts[2]), bpr > 0, w > 0, h > 0 else { return nil }
    let ybytes = Int(parts[4]) ?? 0
    let rows = min(h, ybytes / bpr, data.count / bpr)
    guard rows > 0 else { return nil }
    let gray = malloc(w * rows)!
    defer { free(gray) }
    data.withUnsafeBytes { src in
        let base = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
        let d = gray.assumingMemoryBound(to: UInt8.self)
        for y in 0..<rows {
            let srow = base + y * bpr
            let drow = d + y * w
            var x = 0
            while x + 1 < w {
                let o = (x * 3) / 2
                let p0 = Int(srow[o]) | (Int(srow[o + 1] & 0x0F) << 8)
                let p1 = Int(srow[o + 1] >> 4) | (Int(srow[o + 2]) << 4)
                drow[x]     = UInt8(p0 >> 4)
                drow[x + 1] = UInt8(p1 >> 4)
                x += 2
            }
        }
    }
    let provider = CGDataProvider(data: Data(bytes: gray, count: w * rows) as CFData)!
    guard let img = CGImage(width: w, height: rows, bitsPerComponent: 8,
                            bitsPerPixel: 8, bytesPerRow: w,
                            space: CGColorSpaceCreateDeviceGray(),
                            bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
                            provider: provider, decode: nil,
                            shouldInterpolate: false, intent: .defaultIntent) else { return nil }
    return UIImage(cgImage: img)
}

// Per-row mean/max over the first w bytes of each row: shows WHERE the
// content lives (uniform full-frame data vs header rows vs banded tiles)
// in the log, without another heavy dump.
func frameRowStats(data: Data, geom: String, maxRows: Int = 32) -> String {
    let parts = geom.split(separator: " ")
    guard parts.count >= 5, let w = Int(parts[0]), w > 0,
          let bpr = Int(parts[2]), bpr > 0 else { return "" }
    let ybytes = Int(parts[4]) ?? 0
    let rows = min(maxRows, ybytes / bpr, data.count / bpr)
    var out = "row stats (mean/max, first \(w) bytes):"
    data.withUnsafeBytes { src in
        let base = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
        for r in 0..<rows {
            let srow = base + r * bpr
            var sum = 0, mx = 0
            for x in 0..<w {
                let v = Int(srow[x])
                sum += v
                if v > mx { mx = v }
            }
            out += "\nr\(r): mean=\(sum / w) max=\(mx)"
        }
    }
    return out
}

// MARK: - Frame counter + session holder

// Counts frames actually delivered by the ISP — the definitive proof that
// the capture pipeline (and hence the CamIn kernel stack) is live, not
// merely "running" (an interrupted session reports isRunning == true).
// Also captures the preview ring's IOSurfaceID from each frame, letting
// the sweep resolve gecko's own active ring in the kernel hash table.
final class CameraFrameCounter: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    private(set) var frameCount = 0
    private let lock = NSLock()
    private var _lastSurfaceID: UInt32 = 0
    var lastSurfaceID: UInt32 {
        lock.lock(); defer { lock.unlock() }
        return _lastSurfaceID
    }
    // Strong handle on the last delivered pixel buffer: keeps the
    // IOSurface alive (and in IOSurfaceRoot's hash table) between the
    // callback and any later kernel-side lookup. Without this the ring
    // recycles the surface within a frame or two and find_by_id misses.
    private var lastPB: CVPixelBuffer?
    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        frameCount += 1
        if let pb = CMSampleBufferGetImageBuffer(sampleBuffer),
           let surfRef = CVPixelBufferGetIOSurface(pb) {
            lock.lock()
            _lastSurfaceID = IOSurfaceGetID(surfRef.takeUnretainedValue())
            lastPB = pb   // strong ref — ARC pins the surface for us
            lock.unlock()
        }
    }
    // Atomically snapshot the surface ID + a strong pin on its buffer.
    // The caller MUST keep the returned buffer alive for the entire
    // kernel-side lookup: the hash-table walk takes ~1-2s of throttled
    // reads, during which new frames replace lastPB — releasing the
    // snapshotted surface and letting the pool recycle it out of the
    // hash table before the walk reaches it (the "sid NOT in hash
    // table" failure).
    func pinnedFrameSnapshot() -> (sid: UInt32, pin: CVPixelBuffer?) {
        lock.lock(); defer { lock.unlock() }
        return (_lastSurfaceID, lastPB)
    }
    func reset() { frameCount = 0 }
}

// The AVCaptureSession must NOT be owned by a SwiftUI view: the old
// Coordinator stopped it on dismantle (scroll-out / toggle), and a stopped
// session tears down the entire AppleH13CamIn kernel stack — userclients
// destruct, their vtables collapse to OSObject, and the sweep finds nothing.
// The holder owns the session for the app's lifetime and never stops it.
final class CameraSessionHolder {
    static let shared = CameraSessionHolder()

    let session = AVCaptureSession()
    let frameCounter = CameraFrameCounter()
    private let frameQueue = DispatchQueue(label: "gecko.cam.frames")
    private var isConfigured = false
    private(set) var interruptionInfo: String?

    private init() {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onInterrupted(_:)),
            name: AVCaptureSession.wasInterruptedNotification,
            object: session)
    }

    @objc private func onInterrupted(_ note: Notification) {
        let reason = (note.userInfo?[AVCaptureSessionInterruptionReasonKey] as? Int) ?? -1
        interruptionInfo = "INTERRUPTED reason=\(reason)"
    }

    func start() {
        if !isConfigured {
            session.beginConfiguration()
            session.sessionPreset = .high
            if let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front),
               let input = try? AVCaptureDeviceInput(device: device),
               session.canAddInput(input) {
                session.addInput(input)
                let output = AVCaptureVideoDataOutput()
                output.alwaysDiscardsLateVideoFrames = true
                output.setSampleBufferDelegate(frameCounter, queue: frameQueue)
                if session.canAddOutput(output) {
                    session.addOutput(output)
                }
                isConfigured = true
            }
            session.commitConfiguration()
        }
        guard isConfigured, !session.isRunning else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            self.session.startRunning()
        }
    }

    var isRunning: Bool { session.isRunning }
    var framesDelivered: Int { frameCounter.frameCount }
    var previewSurfaceID: UInt32 { frameCounter.lastSurfaceID }

    // Stop + start the session. The kernel pipeline tears down and fully
    // reconfigures: fresh CamIn userclients are CREATED in the camera
    // daemons and live for a window afterwards — exactly what the sweep's
    // zombie-filtered enum needs. (A long-running session's UCs closed
    // after setup, which is why sweeps only found zombies.)
    func restart() {
        guard isConfigured else { start(); return }
        frameCounter.reset()
        DispatchQueue.global(qos: .userInitiated).async {
            self.session.stopRunning()
            Thread.sleep(forTimeInterval: 0.5)
            self.session.startRunning()
        }
    }
}

// MARK: - Preview view

class CameraPreviewUIView: UIView {
    private var previewLayer: AVCaptureVideoPreviewLayer?
    var session: AVCaptureSession? {
        didSet {
            previewLayer?.removeFromSuperlayer()
            guard let session = session else { return }
            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            layer.frame = bounds
            self.layer.addSublayer(layer)
            previewLayer = layer
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }
}

struct FrontCameraPreview: UIViewRepresentable {
    func makeUIView(context: Context) -> CameraPreviewUIView {
        let view = CameraPreviewUIView()
        view.backgroundColor = .black
        view.session = CameraSessionHolder.shared.session
        CameraSessionHolder.shared.start()
        return view
    }

    func updateUIView(_ uiView: CameraPreviewUIView, context: Context) {}
}
