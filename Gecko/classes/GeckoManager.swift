//
//  GeckoManager.swift
//  gecko
//
//  Created by ruter on 23.03.26.
//

import Combine
import Foundation
import Darwin

final class GeckoManager: ObservableObject {
    @Published var log: String = ""
    @Published var dsrunning: Bool = false
    @Published var dsready: Bool = false
    @Published var dsattempted: Bool = false
    @Published var dsfailed: Bool = false
    @Published var dsprogress: Double = 0.0
    @Published var kernbase: UInt64 = 0
    @Published var kernslide: UInt64 = 0
    
    @Published var kaccessready: Bool = false
    @Published var kaccesserror: String?
    @Published var fileopinprogress: Bool = false
    @Published var testresult: String?
    #if !DISABLE_REMOTECALL
    @Published var rcrunning: Bool = false
    @Published var eligibilitystate: Bool?
    @Published var eu1progress: Double = 0.0
    @Published var eu1running: Bool = false
    @Published var eu2progress: Double = 0.0
    @Published var eu2running: Bool = false
    @Published var rcLastError: String?
    #endif
    
    @Published var vfsready: Bool = false
    @Published var vfsinitlog: String = ""
    @Published var vfsattempted: Bool = false
    @Published var vfsfailed: Bool = false
    @Published var vfsrunning: Bool = false
    @Published var vfsprogress: Double = 0.0
    @Published var sbxready: Bool = false
    @Published var sbxattempted: Bool = false
    @Published var sbxfailed: Bool = false
    @Published var sbxrunning: Bool = false
    @Published var rcready: Bool = false
    @Published var showRespringView: Bool = false
    @Published var respringError: String?
    @Published private(set) var respringPreparing: Bool = false

    // Daemon cache invalidation touches global process state. Keep every caller
    // on one lane so two profile/nuke/respring operations cannot signal and
    // certify the same PID concurrently.
    private let daemonReloadQueue = DispatchQueue(label: "gecko.daemon-cache-reload", qos: .userInitiated)
    // Accessed only on daemonReloadQueue.
    private var respringCommitted = false
    private var unresolvedLaunchServicesReloadFailure = false
    // A plist rewrite is a whole-file read/modify/write transaction. Keep that
    // transaction on one recursive gate through lsd reload and settled readback;
    // recursive entry lets a transaction call reloadDaemonForCache() safely.
    private let idfvTransactionLock = NSRecursiveLock()
    private var idfvRespringCommitted = false
    // High-level workflow state closes the scheduling gap between a UI request
    // and the background thread that acquires idfvTransactionLock.
    private let idfvWorkflowStateLock = NSLock()
    private var idfvWorkflowActive = false
    private var idfvRespringReserved = false
    // Request state is separate from UI state so daemonReloadQueue never has to
    // synchronously call the main queue while it owns the serialization lane.
    private let respringRequestLock = NSLock()
    private var respringRequestInFlight = false
    private var respringRequestCommitted = false
    private var pendingLaunchServicesReload = false
    
    var sbProc: RemoteCall?
    var ytProc = RemoteCall(process: "youtube", useMigFilterBypass: false)
    
    static let shared = GeckoManager()
    static let fontpath = "/System/Library/Fonts/Core/SFUI.ttf"
    static let italicfontpath = "/System/Library/Fonts/Core/SFUIItalic.ttf"
    static let monofontpath = "/System/Library/Fonts/Core/SFUIMono.ttf"
    private init() {}

    struct AppInfo {
        let executable: String
        let displayName: String
        let bundleName: String
        let dataFolder: String
        let bundleFolder: String
    }

    struct IdentityDaemonReloadResult {
        let launchServices: Bool
        // A request that deliberately excludes MobileGestalt reports true here;
        // callers can treat the field as the success of the requested work.
        let mobileGestalt: Bool
        let requiresReboot: Bool
    }

    // Mutable reference state keeps the paired reload bookkeeping local to the
    // serialized manager path without exposing kernel proc addresses to callers.
    private final class IdentityDaemonTargetState {
        let name: String
        let oldPID: pid_t
        let oldProcess: UInt64
        var directRC: Int32?
        var directErrno: Int32?
        var exited = false
        var signalPathClean = true
        var replacementPID: pid_t?
        var replacementProofOK = true

        init(name: String, oldPID: pid_t, oldProcess: UInt64) {
            self.name = name
            self.oldPID = oldPID
            self.oldProcess = oldProcess
        }
    }
    
    func run(completion: ((Bool) -> Void)? = nil) {
        // "Run exploit" is the app's single entry point for engine startup.
        // A successful DarkSword run must also bring up the sandbox escape and
        // VFS before any identity operation is allowed.
        guard !dsrunning else { completion?(dsready); return }
        guard !dsready else { completion?(true); return }
        dsrunning = true
        dsready = false
        dsfailed = false
        dsattempted = true
        dsprogress = 0.0
        log = ""
        
        ds_set_log_callback { messageCStr in
            guard let messageCStr else { return }
            let message = String(cString: messageCStr)
            DispatchQueue.main.async {
                GeckoManager.shared.logmsg("(ds) \(message)")
            }
        }
        ds_set_progress_callback { progress in
            DispatchQueue.main.async {
                GeckoManager.shared.dsprogress = progress
            }
        }
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = ds_run()
            
            DispatchQueue.main.async {
                guard let self else { return }
                self.dsrunning = false
                let success = result == 0 && ds_is_ready()
                if success {
                    self.dsready = true
                    self.dsfailed = false
                    self.kernbase = ds_get_kernel_base()
                    self.kernslide = ds_get_kernel_slide()
                    self.logmsg("\n(ds) exploit success!")
                    self.logmsg(String(format: "(ds) kernel_base:  0x%llx", self.kernbase))
                    self.logmsg(String(format: "(ds) kernel_slide: 0x%llx\n", self.kernslide))
                    globallogger.log("(ds) exploit success!")
                    globallogger.log(String(format: "(ds) kernel_base:  0x%llx", self.kernbase))
                    globallogger.log(String(format: "(ds) kernel_slide: 0x%llx", self.kernslide))
                    globallogger.divider()
                    // Profiles and Containers are gated on vfsready. The
                    // dashboard's Run exploit button only calls run(), so the
                    // follow-up stages belong here rather than in one screen's
                    // completion closure.
                    self.sbxescape { _ in
                        // VFS is still useful when the optional sandbox escape
                        // fails; attempt it either way.
                        self.vfsinit()
                    }
                } else {
                    self.dsfailed = true
                    self.logmsg("\nexploit failed.\n")
                    globallogger.log("exploit failed.")
                    globallogger.divider()
                }
                self.dsprogress = 1.0
                completion?(success)
            }
        }
    }
    
    func logmsg(_ message: String) {
        DispatchQueue.main.async {
            self.log += message + "\n"
            globallogger.log(message)
        }
    }
    
    func kread64(address: UInt64) -> UInt64 {
        guard dsready else { return 0 }
        return ds_kread64(address)
    }
    
    func kwrite64(address: UInt64, value: UInt64) {
        guard dsready else { return }
        ds_kwrite64(address, value)
    }
    
    func kread32(address: UInt64) -> UInt32 {
        guard dsready else { return 0 }
        return ds_kread32(address)
    }
    
    func kwrite32(address: UInt64, value: UInt32) {
        guard dsready else { return }
        ds_kwrite32(address, value)
    }
    
    func panic() {
        guard dsready else { return }
        
        globallogger.log("triggering panic")
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            let kernbase = ds_get_kernel_base()
            globallogger.log("writing to read-only memory at kernel base")
            ds_kwrite64(kernbase, 0xDEADBEEF)
        }
    }
    
    @discardableResult
    func beginIDFVTransaction() -> Bool {
        idfvTransactionLock.lock()
        guard !idfvRespringCommitted else {
            idfvTransactionLock.unlock()
            globallogger.log("idfv transaction: rejected because the respring is already committed")
            return false
        }
        return true
    }

    @discardableResult
    func tryBeginIDFVTransaction() -> Bool {
        guard idfvTransactionLock.try() else {
            globallogger.log("idfv transaction: rejected because another identity operation is active")
            return false
        }
        guard !idfvRespringCommitted else {
            idfvTransactionLock.unlock()
            globallogger.log("idfv transaction: rejected because the respring is already committed")
            return false
        }
        return true
    }

    func endIDFVTransaction() {
        idfvTransactionLock.unlock()
    }

    @discardableResult
    func reserveIDFVWorkflow() -> Bool {
        idfvWorkflowStateLock.lock()
        guard !idfvWorkflowActive && !idfvRespringReserved else {
            idfvWorkflowStateLock.unlock()
            globallogger.log("idfv workflow: rejected because another workflow or respring is active")
            return false
        }
        idfvWorkflowActive = true
        idfvWorkflowStateLock.unlock()
        return true
    }

    // The UI reserves the workflow synchronously before dispatching its worker.
    // Acquire the recursive plist transaction gate only after that worker starts;
    // NSRecursiveLock must be unlocked by the same thread that locked it.
    @discardableResult
    func beginReservedIDFVWorkflow() -> Bool {
        idfvWorkflowStateLock.lock()
        let hasReservation = idfvWorkflowActive && !idfvRespringReserved
        idfvWorkflowStateLock.unlock()
        guard hasReservation else {
            globallogger.log("idfv workflow: background worker started without a reservation")
            return false
        }

        guard beginIDFVTransaction() else {
            releaseIDFVWorkflowReservation()
            return false
        }
        return true
    }

    func endIDFVWorkflow() {
        endIDFVTransaction()
        releaseIDFVWorkflowReservation()
    }

    private func releaseIDFVWorkflowReservation() {
        idfvWorkflowStateLock.lock()
        idfvWorkflowActive = false
        idfvWorkflowStateLock.unlock()
    }

    private func reserveIDFVRespring() -> Bool {
        idfvWorkflowStateLock.lock()
        defer { idfvWorkflowStateLock.unlock() }
        guard !idfvWorkflowActive && !idfvRespringReserved else { return false }
        idfvRespringReserved = true
        return true
    }

    private func releaseIDFVRespringReservation() {
        idfvWorkflowStateLock.lock()
        idfvRespringReserved = false
        idfvWorkflowStateLock.unlock()
    }

    // Drop a daemon's in-memory cache without giving it a graceful-shutdown
    // opportunity to write stale state back over an out-of-band plist edit.
    // Process-exit proof must use the kernel process list: kill(pid, 0) returns
    // EPERM for protected daemons and therefore cannot prove that one exited.
    @discardableResult
    func reloadDaemonForCache(_ name: String, observeReplacement: Bool = false) -> Bool {
        guard beginIDFVTransaction() else { return false }
        defer { endIDFVTransaction() }
        return daemonReloadQueue.sync {
            guard !respringCommitted else {
                globallogger.log("cache reload \(name): rejected because the respring is already committed")
                return false
            }

            let result = reloadDaemonForCacheOnQueue(name, observeReplacement: observeReplacement)
            if name == "lsd" {
                unresolvedLaunchServicesReloadFailure = !result
            }
            return result
        }
    }

    // Reload the two identity cache owners through at most one launchd
    // RemoteCall.  The optional daemon must never get an independent injection
    // ahead of lsd: an unsafe first teardown would otherwise turn a secondary
    // MobileGestalt warning into a failed IDFV activation and blocked respring.
    func reloadIdentityDaemonsForCache(includeMobileGestalt: Bool) -> IdentityDaemonReloadResult {
        let rebootRequired = RemoteCall.launchdRemoteCallRequiresReboot()
        guard beginIDFVTransaction() else {
            return IdentityDaemonReloadResult(
                launchServices: false,
                mobileGestalt: !includeMobileGestalt,
                requiresReboot: rebootRequired
            )
        }
        defer { endIDFVTransaction() }

        return daemonReloadQueue.sync {
            guard !respringCommitted else {
                globallogger.log("cache reload identity pair: rejected because the respring is already committed")
                unresolvedLaunchServicesReloadFailure = true
                return IdentityDaemonReloadResult(
                    launchServices: false,
                    mobileGestalt: !includeMobileGestalt,
                    requiresReboot: RemoteCall.launchdRemoteCallRequiresReboot()
                )
            }

            let result = reloadIdentityDaemonsForCacheOnQueue(
                includeMobileGestalt: includeMobileGestalt
            )
            unresolvedLaunchServicesReloadFailure = !result.launchServices
            return result
        }
    }

    // Must run on daemonReloadQueue.  Both exact proc identities are captured
    // before either signal. Direct signals are sent back-to-back; if both old
    // processes survive, the C pair helper performs both privileged calls in a
    // single synchronously-cleaned launchd session.
    private func reloadIdentityDaemonsForCacheOnQueue(
        includeMobileGestalt: Bool
    ) -> IdentityDaemonReloadResult {
        func processWalkerIsHealthy() -> Bool {
            procbypid(1) != 0
        }

        func failureResult(mobileGestalt: Bool = false) -> IdentityDaemonReloadResult {
            IdentityDaemonReloadResult(
                launchServices: false,
                mobileGestalt: includeMobileGestalt ? mobileGestalt : true,
                requiresReboot: RemoteCall.launchdRemoteCallRequiresReboot()
            )
        }

        guard dsready else {
            globallogger.log("cache reload identity pair: exploit is not ready")
            return failureResult()
        }
        guard !RemoteCall.launchdRemoteCallRequiresReboot()
            || RemoteCall.repairLaunchdResidueIfNeeded() else {
            globallogger.log("cache reload identity pair: launchd RemoteCall is quarantined for this boot")
            return failureResult()
        }
        guard processWalkerIsHealthy() else {
            globallogger.log("cache reload identity pair: kernel process lookup is unavailable")
            return failureResult()
        }

        let lsdName = "lsd"
        let lsdPID = lsdName.withCString { pid_by_name($0) }
        guard lsdPID > 0 else {
            globallogger.log("cache reload lsd: process was not found; absence cannot be proven")
            return failureResult()
        }
        let lsdProcess = procbypid(lsdPID)
        guard lsdProcess != 0 else {
            globallogger.log("cache reload lsd: pid \(lsdPID) vanished before identity capture completed")
            return failureResult()
        }
        let launchServices = IdentityDaemonTargetState(
            name: lsdName,
            oldPID: lsdPID,
            oldProcess: lsdProcess
        )

        var mobileGestalt: IdentityDaemonTargetState?
        var mobileGestaltAbsenceAccepted = !includeMobileGestalt
        var mobileGestaltCaptureFailed = false
        if includeMobileGestalt {
            let name = "MobileGestaltHelper"
            let pid = name.withCString { pid_by_name($0) }
            if pid <= 0 {
                // Unlike lsd, an on-demand helper can be genuinely absent; in
                // that state there is no live runtime cache to invalidate. A
                // second PID lookup and an independent name lookup must agree;
                // a transient false-negative must never certify stale cache.
                let namedProcess = name.withCString { procbyname($0) }
                let confirmedPID = name.withCString { pid_by_name($0) }
                if namedProcess == 0,
                   confirmedPID <= 0,
                   processWalkerIsHealthy() {
                    mobileGestaltAbsenceAccepted = true
                    globallogger.log("cache reload MobileGestaltHelper: not running; no runtime cache to invalidate")
                } else {
                    mobileGestaltCaptureFailed = true
                    globallogger.log("cache reload MobileGestaltHelper: demand-started absence lookup was inconsistent")
                }
            } else {
                let process = procbypid(pid)
                if process == 0 {
                    mobileGestaltCaptureFailed = true
                    globallogger.log("cache reload MobileGestaltHelper: pid \(pid) vanished before exact identity capture")
                } else {
                    mobileGestalt = IdentityDaemonTargetState(
                        name: name,
                        oldPID: pid,
                        oldProcess: process
                    )
                }
            }
        }

        func exactOldProcessIsAlive(_ target: IdentityDaemonTargetState) -> Bool? {
            let currentProcess = procbypid(target.oldPID)
            if currentProcess == target.oldProcess {
                let namedProcess = target.name.withCString { procbyname($0) }
                guard namedProcess == target.oldProcess else {
                    globallogger.log("cache reload \(target.name): PID still matches but name lookup became inconsistent")
                    return nil
                }
                return true
            }
            if currentProcess != 0 {
                // PID reuse still proves that the exact stale proc is gone.
                return false
            }
            guard processWalkerIsHealthy() else {
                globallogger.log("cache reload \(target.name): kernel process lookup was lost while checking pid \(target.oldPID)")
                return nil
            }
            return false
        }

        func waitForOldProcessToExit(
            _ target: IdentityDaemonTargetState,
            milliseconds: Int
        ) -> Bool {
            for _ in 0..<max(1, milliseconds / 100) {
                guard let alive = exactOldProcessIsAlive(target) else { return false }
                if !alive { return true }
                usleep(100_000)
            }
            guard let alive = exactOldProcessIsAlive(target) else { return false }
            return !alive
        }

        // Validate both captures before sending either direct signal.  A bad
        // MobileGestalt lookup is isolated from the mandatory lsd path.
        guard let lsdAliveBeforeSignal = exactOldProcessIsAlive(launchServices) else {
            return failureResult()
        }
        var gestaltAliveBeforeSignal: Bool?
        if let mobileGestalt {
            gestaltAliveBeforeSignal = exactOldProcessIsAlive(mobileGestalt)
            if gestaltAliveBeforeSignal == nil {
                mobileGestalt.signalPathClean = false
                mobileGestaltCaptureFailed = true
            }
        }

        if lsdAliveBeforeSignal {
            globallogger.log("cache reload lsd: hard-stopping old pid \(launchServices.oldPID) (identity pair)")
            launchServices.directRC = kill(launchServices.oldPID, SIGKILL)
            launchServices.directErrno = launchServices.directRC == 0 ? 0 : errno
        } else {
            launchServices.exited = true
            globallogger.log("cache reload lsd: captured process exited before direct signal")
        }
        if let mobileGestalt, gestaltAliveBeforeSignal == true {
            globallogger.log("cache reload MobileGestaltHelper: hard-stopping old pid \(mobileGestalt.oldPID) (identity pair)")
            mobileGestalt.directRC = kill(mobileGestalt.oldPID, SIGKILL)
            mobileGestalt.directErrno = mobileGestalt.directRC == 0 ? 0 : errno
        } else if let mobileGestalt, gestaltAliveBeforeSignal == false {
            mobileGestalt.exited = true
            globallogger.log("cache reload MobileGestaltHelper: captured process exited before direct signal")
        }

        func settleDirectSignal(_ target: IdentityDaemonTargetState) {
            guard let directRC = target.directRC else { return }
            if directRC == 0 {
                target.exited = waitForOldProcessToExit(target, milliseconds: 1_000)
            } else if let alive = exactOldProcessIsAlive(target) {
                // Catch a concurrent exit even when our direct signal was denied.
                target.exited = !alive
            } else {
                target.signalPathClean = false
            }
            globallogger.log(
                "cache reload \(target.name): direct SIGKILL rc=\(directRC) errno=\(target.directErrno ?? 0) exited=\(target.exited)"
            )
        }
        settleDirectSignal(launchServices)
        if let mobileGestalt { settleDirectSignal(mobileGestalt) }

        let lsdSurvived = !launchServices.exited && launchServices.signalPathClean
        let gestaltSurvived = mobileGestalt.map { !$0.exited && $0.signalPathClean } ?? false

        if lsdSurvived && gestaltSurvived, let mobileGestalt {
            let pair = rc_launchd_kill_pair_checked(
                launchServices.oldPID,
                launchServices.oldProcess,
                mobileGestalt.oldPID,
                mobileGestalt.oldProcess
            )
            let sessionClean = pair.session_rc == 0
                && pair.cleanup_rc == 0
                && !pair.reboot_required
            let firstActionAccepted = pair.first_action == RC_LD_TARGET_ALREADY_EXITED
                || (pair.first_action == RC_LD_TARGET_REMOTE_CALLED && pair.first_kill_rc == 0)
            let secondActionAccepted = pair.second_action == RC_LD_TARGET_ALREADY_EXITED
                || (pair.second_action == RC_LD_TARGET_REMOTE_CALLED && pair.second_kill_rc == 0)
            launchServices.signalPathClean = sessionClean && firstActionAccepted
            mobileGestalt.signalPathClean = sessionClean && secondActionAccepted
            launchServices.exited = waitForOldProcessToExit(launchServices, milliseconds: 3_000)
            mobileGestalt.exited = waitForOldProcessToExit(mobileGestalt, milliseconds: 3_000)
            globallogger.log(
                "cache reload identity pair: session=\(pair.session_rc) cleanup=\(pair.cleanup_rc) rebootRequired=\(pair.reboot_required) "
                    + "lsd(action=\(pair.first_action),rc=\(pair.first_kill_rc),oldExited=\(launchServices.exited)) "
                    + "MobileGestaltHelper(action=\(pair.second_action),rc=\(pair.second_kill_rc),oldExited=\(mobileGestalt.exited))"
            )
        } else {
            // If only one exact stale proc survives, preserve the existing
            // checked one-target path. This still consumes at most one launchd
            // session for the complete identity reload.
            var privilegedTarget: IdentityDaemonTargetState?
            if lsdSurvived {
                privilegedTarget = launchServices
            } else if gestaltSurvived && launchServices.signalPathClean {
                privilegedTarget = mobileGestalt
            } else if gestaltSurvived {
                // Never risk PID 1 solely for the optional helper after the
                // primary process proof itself became inconsistent.
                mobileGestalt?.signalPathClean = false
                globallogger.log("cache reload MobileGestaltHelper: privileged fallback skipped because lsd identity proof failed")
            }

            if let privilegedTarget {
                let privilegedRC = privilegedTarget.name.withCString {
                    rc_launchd_kill_checked(
                        privilegedTarget.oldPID,
                        SIGKILL,
                        $0,
                        privilegedTarget.oldProcess
                    )
                }
                let cleanupSafe = (privilegedRC == 0 || privilegedRC == 1)
                    && !RemoteCall.launchdRemoteCallRequiresReboot()
                privilegedTarget.signalPathClean = cleanupSafe
                privilegedTarget.exited = waitForOldProcessToExit(
                    privilegedTarget,
                    milliseconds: 3_000
                )
                globallogger.log(
                    "cache reload \(privilegedTarget.name): launchd SIGKILL rc=\(privilegedRC) "
                        + "oldExited=\(privilegedTarget.exited) cleanupSafe=\(cleanupSafe)"
                )
            }
        }

        // Replacement observation happens only after launchd's thread and
        // exception policy have been synchronously restored. lsd is a mandatory
        // long-lived cache owner, so retain its full replacement proof window.
        // MobileGestaltHelper is demand-started: once its exact old proc is
        // proven gone, one consistent post-cleanup snapshot proves either a
        // fresh replacement or that no live runtime cache currently exists.
        func replacementSnapshot(
            for target: IdentityDaemonTargetState
        ) -> (pid: pid_t?, consistent: Bool) {
            let namedProcess = target.name.withCString { procbyname($0) }
            if namedProcess == 0 {
                let confirmedPID = target.name.withCString { pid_by_name($0) }
                return (nil, confirmedPID <= 0 && processWalkerIsHealthy())
            }
            guard namedProcess != target.oldProcess else { return (nil, false) }
            let pid = target.name.withCString { pid_by_name($0) }
            guard pid > 0, procbypid(pid) == namedProcess else { return (nil, false) }
            return (pid, true)
        }

        let replacementTargets = [launchServices]
            .filter { $0.exited && $0.signalPathClean }
        if !replacementTargets.isEmpty {
            for _ in 0..<30 {
                for target in replacementTargets where target.replacementPID == nil {
                    let snapshot = replacementSnapshot(for: target)
                    if let pid = snapshot.pid {
                        target.replacementPID = pid
                        globallogger.log("cache reload \(target.name): replacement pid \(pid) is ready")
                    }
                }
                if replacementTargets.allSatisfy({ $0.replacementPID != nil }) { break }
                usleep(100_000)
            }
            for target in replacementTargets where target.replacementPID == nil {
                let finalSnapshot = replacementSnapshot(for: target)
                guard finalSnapshot.consistent, processWalkerIsHealthy() else {
                    target.replacementProofOK = false
                    globallogger.log("cache reload \(target.name): replacement observation failed because process lookup became inconsistent")
                    continue
                }
                // A Mach-service job may remain stopped until its next client.
                globallogger.log("cache reload \(target.name): old pid exited; no replacement observed (demand-started)")
            }
        }

        if let mobileGestalt,
           mobileGestalt.exited,
           mobileGestalt.signalPathClean {
            let snapshot = replacementSnapshot(for: mobileGestalt)
            if let pid = snapshot.pid {
                mobileGestalt.replacementPID = pid
                globallogger.log("cache reload MobileGestaltHelper: replacement pid \(pid) is ready")
            } else if snapshot.consistent, processWalkerIsHealthy() {
                globallogger.log("cache reload MobileGestaltHelper: old pid exited; no replacement observed (demand-started, accepted immediately)")
            } else {
                mobileGestalt.replacementProofOK = false
                globallogger.log("cache reload MobileGestaltHelper: replacement observation failed because process lookup became inconsistent")
            }
        }

        let requiresReboot = RemoteCall.launchdRemoteCallRequiresReboot()
        var launchServicesOK = launchServices.exited
            && launchServices.signalPathClean
            && launchServices.replacementProofOK
        var mobileGestaltOK: Bool
        if !includeMobileGestalt {
            mobileGestaltOK = true
        } else if let mobileGestalt {
            mobileGestaltOK = mobileGestalt.exited
                && mobileGestalt.signalPathClean
                && mobileGestalt.replacementProofOK
        } else {
            mobileGestaltOK = mobileGestaltAbsenceAccepted && !mobileGestaltCaptureFailed
        }
        if requiresReboot {
            launchServicesOK = false
            if includeMobileGestalt { mobileGestaltOK = false }
        }
        if !launchServicesOK {
            globallogger.log("cache reload lsd: FAILED; exact exit, replacement state, and safe cleanup were not all proven")
        }
        if includeMobileGestalt && !mobileGestaltOK {
            globallogger.log("cache reload MobileGestaltHelper: FAILED; runtime cache invalidation was not proven")
        }
        return IdentityDaemonReloadResult(
            launchServices: launchServicesOK,
            mobileGestalt: mobileGestaltOK,
            requiresReboot: requiresReboot
        )
    }

    // Must run on daemonReloadQueue.
    private func reloadDaemonForCacheOnQueue(_ name: String, observeReplacement: Bool) -> Bool {
        guard dsready else {
            globallogger.log("cache reload \(name): exploit is not ready")
            return false
        }

        // PID 1 is only found after a real kernel proc-list walk.  Looking up
        // our own PID can return the cached self proc immediately and cannot
        // prove that the walker is healthy.
        func processWalkerIsHealthy() -> Bool {
            procbypid(1) != 0
        }

        guard processWalkerIsHealthy() else {
            globallogger.log("cache reload \(name): kernel process lookup is unavailable")
            return false
        }

        let isDemandStartedMobileGestalt = name == "MobileGestaltHelper"
        let oldPID = name.withCString { pid_by_name($0) }
        guard oldPID > 0 else {
            if isDemandStartedMobileGestalt {
                let namedProcess = name.withCString { procbyname($0) }
                let confirmedPID = name.withCString { pid_by_name($0) }
                guard namedProcess == 0,
                      confirmedPID <= 0,
                      processWalkerIsHealthy() else {
                    globallogger.log("cache reload \(name): demand-started absence lookup was inconsistent")
                    return false
                }
                globallogger.log("cache reload \(name): not running; no runtime cache to invalidate")
                return true
            }
            // procbyname has no tri-state result that distinguishes a genuine
            // absence from an interrupted/corrupt walk.  Cache invalidation is
            // fail-closed: never call an unproven absence a successful reload.
            globallogger.log("cache reload \(name): process was not found; absence cannot be proven")
            return false
        }

        let oldProcess = procbypid(oldPID)
        guard oldProcess != 0 else {
            globallogger.log("cache reload \(name): pid \(oldPID) vanished before invalidation")
            return false
        }

        func oldProcessIsAlive() -> Bool? {
            let currentProcess = procbypid(oldPID)
            if currentProcess == oldProcess {
                let namedProcess = name.withCString { procbyname($0) }
                guard namedProcess == oldProcess else {
                    globallogger.log("cache reload \(name): PID still matches but name lookup became inconsistent")
                    return nil
                }
                return true
            }
            if currentProcess != 0 {
                // The PID was reused, but the exact stale proc is gone.
                return false
            }

            // A zero result is only exit proof while the kernel process walker
            // itself is still healthy. Otherwise KRW loss could certify a live
            // daemon as dead and recreate the original false-success bug.
            guard processWalkerIsHealthy() else {
                globallogger.log("cache reload \(name): kernel process lookup was lost while waiting for pid \(oldPID)")
                return nil
            }
            return false
        }

        func waitForOldProcessToExit(_ milliseconds: Int) -> Bool {
            for _ in 0..<max(1, milliseconds / 100) {
                guard let alive = oldProcessIsAlive() else { return false }
                if !alive { return true }
                usleep(100_000)
            }
            guard let alive = oldProcessIsAlive() else { return false }
            return !alive
        }

        globallogger.log("cache reload \(name): hard-stopping old pid \(oldPID)")
        guard let aliveBeforeSignal = oldProcessIsAlive() else {
            return false
        }
        var exited = false
        if !aliveBeforeSignal {
            exited = true
            globallogger.log("cache reload \(name): captured process exited before direct signal")
        } else {
            let directRC = kill(oldPID, SIGKILL)
            let directErrno = directRC == 0 ? 0 : errno
            exited = directRC == 0 && waitForOldProcessToExit(1_000)
            globallogger.log("cache reload \(name): direct SIGKILL rc=\(directRC) errno=\(directErrno) exited=\(exited)")

            if !exited {
                let privilegedRC = name.withCString {
                    rc_launchd_kill_checked(oldPID, SIGKILL, $0, oldProcess)
                }
                let oldProcessExited = waitForOldProcessToExit(3_000)
                let privilegedPathClean = privilegedRC == 0 || privilegedRC == 1
                exited = oldProcessExited && privilegedPathClean
                globallogger.log("cache reload \(name): launchd SIGKILL rc=\(privilegedRC) oldExited=\(oldProcessExited) cleanupSafe=\(privilegedPathClean)")
            }
        }

        guard exited else {
            globallogger.log("cache reload \(name): FAILED; daemon exit and safe privileged cleanup were not both proven")
            return false
        }

        guard observeReplacement else { return true }
        if isDemandStartedMobileGestalt {
            // One post-cleanup snapshot is enough for this Mach-service job:
            // either a different exact proc is live, or no cache owner exists.
            // Every ambiguous name/PID/walker combination fails closed.
            let namedProcess = name.withCString { procbyname($0) }
            if namedProcess == 0 {
                let replacementPID = name.withCString { pid_by_name($0) }
                guard replacementPID <= 0, processWalkerIsHealthy() else {
                    globallogger.log("cache reload \(name): demand-started replacement snapshot was inconsistent")
                    return false
                }
                globallogger.log("cache reload \(name): old pid exited; no replacement observed (demand-started, accepted immediately)")
                return true
            }
            guard namedProcess != oldProcess else {
                globallogger.log("cache reload \(name): stale exact process remained visible after exit proof")
                return false
            }
            let replacementPID = name.withCString { pid_by_name($0) }
            guard replacementPID > 0,
                  procbypid(replacementPID) == namedProcess else {
                globallogger.log("cache reload \(name): replacement snapshot was inconsistent")
                return false
            }
            globallogger.log("cache reload \(name): replacement pid \(replacementPID) is ready")
            return true
        }
        for _ in 0..<30 {
            let replacementPID = name.withCString { pid_by_name($0) }
            if replacementPID > 0 && replacementPID != oldPID {
                globallogger.log("cache reload \(name): replacement pid \(replacementPID) is ready")
                return true
            }
            usleep(100_000)
        }

        // Mach-service jobs may remain stopped until the next client request.
        // The stale owner is proven dead; any later instance must start fresh.
        guard processWalkerIsHealthy() else {
            globallogger.log("cache reload \(name): replacement observation failed because kernel process lookup was lost")
            return false
        }
        globallogger.log("cache reload \(name): old pid exited; no replacement observed (demand-started)")
        return true
    }

    func respring(reloadLaunchServices: Bool = false) {
        globallogger.log(reloadLaunchServices
            ? "respring: request received (reload LaunchServices)"
            : "respring: request received (without LaunchServices reload)")
        // Claim the logical operation before doing asynchronous work.
        // A later IDFV request upgrades a pending plain respring; it can never be
        // silently downgraded by whichever button happened to be tapped first.
        respringRequestLock.lock()
        if respringRequestInFlight {
            let upgraded = !respringRequestCommitted
                && reloadLaunchServices
                && !pendingLaunchServicesReload
            if upgraded { pendingLaunchServicesReload = true }
            let committed = respringRequestCommitted
            respringRequestLock.unlock()
            if upgraded {
                globallogger.log("respring: pending request upgraded to reload LaunchServices")
            } else if committed {
                globallogger.log("respring: request arrived after the respring was committed")
            } else {
                globallogger.log("respring: request joined the respring already being prepared")
            }
            return
        }
        // A plain respring only crashes SpringBoard through the GPU and never
        // touches launchd, so the launchd quarantine must not block it.  Only
        // the LaunchServices-reload variant performs a PID 1 session; that one
        // attempts residue repair before refusing.
        if reloadLaunchServices
            && RemoteCall.launchdRemoteCallRequiresReboot()
            && !RemoteCall.repairLaunchdResidueIfNeeded() {
            respringRequestLock.unlock()
            let message = "A launchd cache-reload attempt left a thread parked in PID 1. Reboot once before respringing with the LaunchServices reload."
            globallogger.log("respring: \(message)")
            DispatchQueue.main.async { [weak self] in self?.respringError = message }
            return
        }
        guard reserveIDFVRespring() else {
            respringRequestLock.unlock()
            let message = "An identity operation is still running. Wait for it to finish, then retry the respring."
            globallogger.log("respring: \(message)")
            DispatchQueue.main.async { [weak self] in self?.respringError = message }
            return
        }
        respringRequestInFlight = true
        respringRequestCommitted = false
        pendingLaunchServicesReload = reloadLaunchServices
        respringRequestLock.unlock()

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.respringPreparing = true
            self.respringError = nil
            globallogger.log(reloadLaunchServices
                ? "respring: reloading LaunchServices before SpringBoard"
                : "respring: waiting for any active cache reload before SpringBoard")
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            guard self.tryBeginIDFVTransaction() else {
                DispatchQueue.main.async {
                    self.finishPreparedRespring(
                        cacheReloaded: false,
                        failureMessage: "An identity operation is still running or a respring is already committed. Wait for it to finish, then retry."
                    )
                }
                return
            }
            let reloaded = self.daemonReloadQueue.sync { () -> Bool in
                guard !self.respringCommitted else { return false }

                self.respringRequestLock.lock()
                let needsLaunchServicesReload = self.pendingLaunchServicesReload
                self.respringRequestCommitted = true
                self.respringRequestLock.unlock()

                let result: Bool
                if needsLaunchServicesReload {
                    result = self.reloadDaemonForCacheOnQueue("lsd", observeReplacement: true)
                    self.unresolvedLaunchServicesReloadFailure = !result
                } else {
                    // A plain respring queued behind a failed lsd invalidation
                    // must not hide that failure by crashing SpringBoard anyway.
                    result = !self.unresolvedLaunchServicesReloadFailure
                }
                if result {
                    self.respringCommitted = true
                }
                return result
            }
            if reloaded { self.idfvRespringCommitted = true }
            self.endIDFVTransaction()
            DispatchQueue.main.async {
                self.finishPreparedRespring(cacheReloaded: reloaded)
            }
        }
    }

    // Main queue only.
    private func finishPreparedRespring(cacheReloaded: Bool, failureMessage: String? = nil) {
        respringRequestLock.lock()
        respringRequestInFlight = false
        respringRequestCommitted = false
        pendingLaunchServicesReload = false
        respringRequestLock.unlock()
        releaseIDFVRespringReservation()
        respringPreparing = false
        guard cacheReloaded else {
            let message = failureMessage
                ?? "LaunchServices did not release its old IDFV cache. The respring was not started."
            globallogger.log("respring: \(message)")
            respringError = message
            return
        }
        globallogger.log("respring: triggering GPU crash respring")
        showRespringView = true
    }

    // Instant reboot: corrupt the kernel base → immediate panic, no graceful
    // wind-down. Kept as a recovery option; IDFV application normally uses the
    // verified LaunchServices reload in respring(reloadLaunchServices:).
    func forceReboot() {
        globallogger.log("forceReboot: instant panic reboot (no graceful wind-down)")
        ds_kwrite64(ds_get_kernel_base(), 0xDEADBEEF)
    }
    
    func vfsinit(completion: ((Bool) -> Void)? = nil) {
        guard dsready else { completion?(false); return }
        guard !vfsrunning, !vfsready else { completion?(vfsready); return }
        vfs_setlogcallback(GeckoManager.vfslogcallback)
        vfs_setprogresscallback { progress in
            DispatchQueue.main.async {
                GeckoManager.shared.vfsprogress = progress
            }
        }
        vfsattempted = true
        vfsfailed = false
        vfsrunning = true
        vfsprogress = 0.0
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let r = vfs_init()
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.vfsready = (r == 0 && vfs_isready())
                if self.vfsready {
                    self.vfsfailed = false
                    self.logmsg("\nvfs ready!\n")
                } else {
                    self.vfsfailed = true
                    self.logmsg("\nvfs init failed.\n")
                }
                self.vfsrunning = false
                self.vfsprogress = 1.0
                completion?(self.vfsready)
            }
        }
    }
    
    func sbxescape(completion: ((Bool) -> Void)? = nil) {
        guard dsready else { completion?(false); return }
        guard !sbxrunning, !sbxready else { completion?(sbxready); return }
        sbxattempted = true
        sbxfailed = false
        sbxrunning = true
        
        sbx_setlogcallback(GeckoManager.sbxlogcallback)
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let r = sbx_escape(ds_get_our_proc())
            DispatchQueue.main.async {
                guard let self else { return }
                self.sbxready = (r == 0)
                if self.sbxready {
                    self.sbxfailed = false
                    self.logmsg("\nsandbox escape ready!\n")
                } else {
                    self.sbxfailed = true
                    self.logmsg("\nsandbox escape failed.\n")
                }
                self.sbxrunning = false
                completion?(self.sbxready)
            }
        }
    }
    private static let sbxlogcallback: @convention(c) (UnsafePointer<CChar>?) -> Void = { msg in
        guard let msg = msg else { return }
        let s = String(cString: msg)
        DispatchQueue.main.async {
            GeckoManager.shared.logmsg("(sbx) " + s)
        }
    }
    
    private static let vfslogcallback: @convention(c) (UnsafePointer<CChar>?) -> Void = { msg in
        guard let msg = msg else { return }
        let s = String(cString: msg)
        DispatchQueue.main.async {
            GeckoManager.shared.vfsinitlog += "(vfs) " + s + "\n"
            GeckoManager.shared.logmsg("(vfs) " + s)
        }
    }
    
    func vfslistdir(path: String) -> [(name: String, isDir: Bool)]? {
        guard vfsready else {
            logmsg(" listdir: not ready (\(path))")
            return nil
        }
        var ptr: UnsafeMutablePointer<vfs_entry_t>?
        var count: Int32 = 0
        let r = vfs_listdir(path, &ptr, &count)
        guard r == 0, let entries = ptr else {
            logmsg(" listdir failed (\(path)) r=\(r)")
            return nil
        }
        defer { vfs_freelisting(entries) }
        
        var items: [(String, Bool)] = []
        for i in 0..<Int(count) {
            let e = entries[i]
            let name = withUnsafePointer(to: e.name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
            }
            items.append((name, e.d_type == 4))
        }
        logmsg(" listdir \(path) -> \(items.count)")
        return items.sorted { $0.0.lowercased() < $1.0.lowercased() }
    }
    
    func vfsread(path: String, maxSize: Int = 512 * 1024) -> Data? {
        guard vfsready else { return nil }
        var fsz = vfs_filesize(path)
        if fsz <= 0 {
            fsz = vfs_read_filesize(path)
        }
        if fsz <= 0 { return nil }
        let toRead = min(Int(fsz), maxSize)
        var buf = [UInt8](repeating: 0, count: toRead)
        let n = vfs_read(path, &buf, toRead, 0)
        if n <= 0 { return nil }
        return Data(buf.prefix(Int(n)))
    }
    
    func vfswrite(path: String, data: Data) -> Bool {
        guard vfsready else { return false }
        return data.withUnsafeBytes { ptr in
            let n = vfs_write(path, ptr.baseAddress, data.count, 0)
            return n > 0
        }
    }
    
    func vfssize(path: String) -> Int64 {
        guard vfsready else { return -1 }
        return vfs_filesize(path)
    }
    
    func vfsoverwritefromlocalpath(target: String, source: String) -> Bool {
        print("(vfs) target \(source) -> \(target)")
        
        guard vfsready else {
            print("(vfs) not ready")
            return false
        }
        
        guard FileManager.default.fileExists(atPath: source) else {
            print("(vfs) source file not found: \(source)")
            return false
        }
        
        let r = vfs_overwritefile(target, source)
        
        print("(vfs) vfs_overwritefile returned: \(r)")
        
        if r == 0 {
            print("(vfs) file overwritten")
        } else {
            print("(vfs) failed to overwrite file")
        }
        
        return r == 0
    }
    
    func vfsoverwritewithdata(target: String, data: Data) -> Bool {
        guard vfsready else { return false }
        let tmp = NSTemporaryDirectory() + "vfs_src_\(arc4random()).bin"
        do { try data.write(to: URL(fileURLWithPath: tmp)) } catch { return false }
        let ok = vfsoverwritefromlocalpath(target: target, source: tmp)
        try? FileManager.default.removeItem(atPath: tmp)
        return ok
    }
    
    private func sbxoverwrite(path: String, data: Data) -> (ok: Bool, message: String) {
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if fd == -1 {
            return (false, "sbx open failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }
        defer { close(fd) }
        
        var total = 0
        let wroteAll = data.withUnsafeBytes { ptr -> Bool in
            guard let base = ptr.baseAddress else { return ptr.count == 0 }
            while total < ptr.count {
                let n = write(fd, base.advanced(by: total), ptr.count - total)
                if n <= 0 { return false }
                total += n
            }
            return true
        }
        
        if !wroteAll {
            return (false, "sbx write failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }
        
        return (true, "ok (\(total) bytes)")
    }
    
    @discardableResult
    func gecko_overwritefile(target: String, source: String) -> (ok: Bool, message: String) {
        guard FileManager.default.fileExists(atPath: source) else {
            return (false, "source file not found: \(source)")
        }
        
        let result: (ok: Bool, message: String)
        if sbxready {
            do {
                let data = try Data(contentsOf: URL(fileURLWithPath: source))
                result = sbxoverwrite(path: target, data: data)
            } catch {
                result = (false, "sbx read source failed: \(error.localizedDescription)")
            }
        } else {
            result = (false, "sbx not ready")
        }
        
        if result.ok {
            return result
        }
        
        guard vfsready else {
            return (false, result.message + " | vfs not ready")
        }
        
        let ok = vfsoverwritefromlocalpath(target: target, source: source)
        return ok ? (true, "ok (vfs overwrite)") : (false, result.message + " | vfs overwrite failed")
    }
    
    @discardableResult
    func gecko_overwritefile(target: String, data: Data) -> (ok: Bool, message: String) {
        let result = sbxready ? sbxoverwrite(path: target, data: data) : (false, "sbx not ready")
        if result.0 {
            return result
        }
        
        guard vfsready else {
            return (false, result.1 + ", vfs not ready")
        }
        
        let ok = vfsoverwritewithdata(target: target, data: data)
        return ok ? (true, "vfs overwrite ok") : (false, result.1 + ", vfs overwrite failed")
    }
    
	    func vfszeropage(at path: String, dumb: Bool) -> Bool {
	        if dumb {
	            guard vfsready else {
	                self.logmsg("(vfs) zerofile failed (vfs not ready)")
	                return false
	            }
	            let ok = path.withCString { vfs_zerofile($0) } == 0
	            if ok {
	                self.logmsg("(vfs) zeroed \(path)")
	                return true
	            } else {
	                self.logmsg("(vfs) zerofile failed")
	                return false
	            }
	        } else {
	            let result = path.withCString { cpath in
	                vfs_zeropage(cpath, 0)
	            }
            
            if result != 0 {
                self.logmsg("(vfs) zeropage failed")
                return false
            }
            
            self.logmsg("(vfs) zeroed first page of \(path)")
            return true
        }
    }
    
    func sbxgettoken(pid: Int32) -> UInt64? {
        let addr = sbx_gettoken(pid)

        guard addr != 0 else {
            return nil
        }

        return addr
    }

    func sbxgettokenstring(pid: Int32) -> String? {
        guard let cstr = sbx_copytoken(pid) else {
            return nil
        }
        defer { sbx_freestr(cstr) }
        return String(cString: cstr)
    }

    func sbxissuetoken(extClass: String, path: String) -> String? {
        guard let cstr = sbx_issue_token(extClass, path) else {
            return nil
        }
        defer { sbx_freestr(cstr) }
        return String(cString: cstr)
    }
    
    func sbxelevate() {
        DispatchQueue.main.async {
            sbx_elevate();
        }
    }
    
    func isapfs(_ path: String) -> Bool {
        var s = statfs()
        guard path.withCString({ statfs($0, &s) }) == 0 else {
            return false
        }
        
        let fstypename = s.f_fstypename
        return withUnsafePointer(to: fstypename) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: fstypename)) {
                String(cString: $0) == "apfs"
            }
        }
    }

    // inspired by nugget from leminlimez
    func PPHelper() -> Bool {
        do {
            let fm = FileManager.default
            let dataFolder = "/private/var/mobile/Containers/Data/Application"
            let bundleFolder = "/private/var/containers/Bundle/Application"
            var bundleIDs = ["com.apple.PosterBoard"]
            if UIDevice.current.userInterfaceIdiom == .phone {
                bundleIDs.append("com.apple.CarPlayWallpaper")
            }
            guard let appList = getAppList() else { return false}
            var hashes: [String:String] = [:]
            for bundleID in bundleIDs {
                if let appInfo = appList[bundleID] {
                    hashes[bundleID] = appInfo.dataFolder
                } else {
                    // this shouldn't happen
                    logmsg("Could not find app with bundle ID \(bundleID).")
                    return false
                }
            }
            var PPbundleID = "com.leemin.Pocket-Poster"
            for (bundleID, info) in appList {
                if info.executable == "Pocket Poster" {
                    PPbundleID = bundleID
                    break
                } else if info.executable == "LiveContainer" {
                    PPbundleID = bundleID
                }
            }
            if let PPHash = appList[PPbundleID]?.dataFolder {
                for bundleID in hashes.keys {
                    let fileName = "Nugget" + bundleID.replacingOccurrences(of: "com.apple.", with: "") + "Hash"
                    let content = hashes[bundleID]!
                    let filePath = dataFolder + "/" + PPHash + "/Documents/" + fileName
                    try content.write(to: URL(fileURLWithPath: filePath), atomically: true, encoding: .utf8)
                    logmsg("Wrote hash \(content) to \(filePath)")
                }
                return true
            } else {
                logmsg("Please install Pocket Poster before using Pocket Poster Helper. If you do have Pocket Poster installed, make sure you did not modify the bundle ID. If you installed Pocket Poster inside of LiveContainer, make sure you also did not modify the bundle ID of LiveContainer.")
                return false
            }
        } catch {
            logmsg("Error with Pocket Poster Helper: \(error.localizedDescription)")
            return false
        }
    }

    func getAppList() -> [String:AppInfo]? {
        let fm = FileManager.default
        let dataFolder = "/private/var/mobile/Containers/Data/Application"
        let bundleFolder = "/private/var/containers/Bundle/Application"
        var appList: [String:AppInfo] = [:]
        do {
            let appData = try fm.contentsOfDirectory(atPath: dataFolder)
            for app in appData {
                if let plist = NSDictionary(contentsOf: URL(fileURLWithPath: dataFolder + "/" + app + "/.com.apple.mobile_container_manager.metadata.plist")),
                    let bundleID = plist["MCMMetadataIdentifier"] as? String {
                    appList[bundleID] = AppInfo(executable: "", displayName: "", bundleName: "", dataFolder: app, bundleFolder: "")
                }
            }

            let appBundles = try fm.contentsOfDirectory(atPath: bundleFolder)
            for app in appBundles {
                let appPath = bundleFolder + "/" + app
                let contents = try fm.contentsOfDirectory(atPath: appPath)
                for item in contents {
                    if item.hasSuffix(".app") {
                        if let plist = NSDictionary(contentsOf: URL(fileURLWithPath: appPath + "/" + item + "/Info.plist")),
                            let bundleID = plist["CFBundleIdentifier"] as? String {
                            let executable = plist["CFBundleExecutable"] as? String ?? ""
                            let displayName = plist["CFBundleDisplayName"] as? String ?? ""
                            let bundleName = plist["CFBundleName"] as? String ?? ""
                            let dataFolderID = appList[bundleID]?.dataFolder ?? ""
                            let appInfo = AppInfo(executable: executable, displayName: displayName, bundleName: bundleName, dataFolder: dataFolderID, bundleFolder: app)
                            appList[bundleID] = appInfo
                        }
                        break
                    }
                }

            }
        } catch {
            logmsg("Error getting app list: \(error.localizedDescription)")
            return nil
        }
        return appList
    }

    @discardableResult
    func apfsown(path: String, uid: UInt32, gid: UInt32) -> Bool {
        if !isapfs(path) {
            print("\(path) is apfs!")
        }
        
        let result = path.withCString { cPath in
            apfs_own(cPath, uid_t(uid), gid_t(gid))
        }
        
        if result != 0 {
            print("failed to chown \(path)")
            return false
        }
        
        print("changed owner of \(path) to \(uid):\(gid)!")
        return true
    }
    
    #if !DISABLE_REMOTECALL
    func rcinit(process: String, migbypass: Bool = false, completion: ((Bool) -> Void)? = nil) {
        guard dsready, !rcready else {
            completion?(false)
            return
        }
        
        rcrunning = true
        rcLastError = nil
        logmsg("initializing remote call on \(process)...")
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.sbProc = RemoteCall(process: process, useMigFilterBypass: migbypass)
            
            DispatchQueue.main.async {
                guard let self = self else { return }
                let success = self.sbProc != nil
                if success {
                    self.logmsg("remote call initialized on \(process)")
                    self.rcLastError = nil
                    self.rcrunning = false
                    self.rcready = true
                } else {
                    self.logmsg("remote call init failed on \(process)")
                    let error = RemoteCall.lastInitError()
                    self.rcLastError = error
                    if let error, !error.isEmpty {
                        self.logmsg("remote call init failed on \(process): \(error)")
                    } else {
                        self.logmsg("remote call init failed on \(process)")
                    }
                    self.rcrunning = false
                }
                completion?(success)
            }
        }
    }
    
    func rcinitDaemon(serviceName: String, framework: String? = nil, process: String, migbypass: Bool = false, completion: ((RemoteCall?) -> Void)? = nil) {
        guard dsready, let sbProc else {
            completion?(nil)
            return
        }
        
        rcrunning = true
        logmsg("initializing remote call on \(process)...")
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if process.withCString({ proc_find_by_name($0) == 0 }) {
                wake_up_daemon(sbProc, serviceName, framework)
                sleep(1) // give the daemon some time to start up
            }
            
            let proc = RemoteCall(process: process, useMigFilterBypass: migbypass)
            completion?(proc)
            
            DispatchQueue.main.async {
                guard let self = self else { return }
                let success = proc != nil
                if success {
                    self.logmsg("remote call initialized on \(process)")
                    self.rcrunning = false
                } else {
                    let error = RemoteCall.lastInitError()
                    if let error, !error.isEmpty {
                        self.logmsg("remote call init failed on \(process): \(error)")
                    } else {
                        self.logmsg("remote call init failed on \(process)")
                    }
                    self.rcrunning = false
                }
            }
        }
    }
    
    func rcdestroy(completion: (() -> Void)? = nil) {
        guard rcready else { return }
        
        logmsg("destroying remote call session...")
        rcready = false
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.sbProc?.destroy()
            
            DispatchQueue.main.async {
                self?.logmsg("remote call session destroyed")
                completion?()
            }
        }
    }
    
    //  params:
    //  - name: function to call
    //  - args: up to 8 args in registers (x0-x7) and extra args passed to stack pointer
    //  - timeout: timeout in ms
    //  ret: return value from rc
    func rccall(name: String, args: [UInt64] = [], timeout: Int32 = 100) -> UInt64 {
        guard rcready else { return 0 }
        let RTLD_DEFAULT = UnsafeMutableRawPointer(bitPattern: -2)
        let ptr = dlsym(RTLD_DEFAULT, name)
        var argsCopy = args
        return name.withCString { (cName: UnsafePointer<CChar>) -> UInt64 in
            UInt64(argsCopy.withUnsafeMutableBufferPointer { buffer in
                sbProc?.doStable(
                    withTimeout: timeout,
                    functionName: UnsafeMutablePointer(mutating: cName),
                    functionPointer: ptr,
                    args: buffer.baseAddress,
                    argCount: UInt(args.count)
                ) ?? 0
            })
        }
    }
    #endif
}
