// credmgr-session-watch — the macOS session-event helper (register X09, docs/32 §4.3, ADR-188).
//
// Long-running, started and supervised by credmgrd only, from credmgrd's own directory. It tells the broker when
// this Mac is about to sleep, when its screen locks and when the user leaves the console (fast user switch); the
// broker locks the vault. It holds no secret, is sent none, and cannot unlock anything: compromised, it can at
// worst fail to report, which the broker turns into a lock (SL-1 to SL-3).
//
// Why a helper process and not FFI: credmgrd keeps `deny(unsafe_code)` to three justified modules; IOKit,
// CoreFoundation and the CGSession API are native here (the ADR-098 precedent of credmgr-presence).
//
// Protocol, one JSON object per line:
//   stdout  {"ready":{"power":B,"screen_lock":B,"console":B}}   once, first; false = that source is not observed
//           {"event":"will_sleep"|"screen_locked"|"left_console","seq":N}
//           {"alive":N}                                          every 10 seconds (SL-1)
//   stdin   {"ack":N}                                            the broker locked after will_sleep N
// Sources: IORegisterForSystemPower (will-sleep; sleep is held until the ack or 2 seconds, whichever is first, and
// never vetoed); the distributed notification com.apple.screenIsLocked (undocumented, the app already relies on it);
// a 2-second CGSessionCopyCurrentDictionary poll as the backstop for the screen lock and leaving the console.
// Outside a GUI session (an SSH start) CGSession returns nothing, and screen_lock and console report false.
// When stdin closes (the broker went away) the helper exits. No network code is linked or called.
//
// NOT COMPILED IN CI: the repository's runners are Linux. Build and check it on a Mac with build.sh.

import CoreGraphics
import Foundation
import IOKit
import IOKit.pwr_mgt

#if SESSIONWATCH_TEST
let variant = "credmgr-session-watch-variant:test"
#else
let variant = "credmgr-session-watch-variant:production"
#endif

// IOKit's message numbers are C macros (iokit_common_msg) that Swift does not import: sys_iokit | sub_iokit_common | n.
let kMsgCanSystemSleep: UInt32 = 0xE000_0270
let kMsgSystemWillSleep: UInt32 = 0xE000_0280

let ackTimeout: TimeInterval = 2
let heartbeatInterval: TimeInterval = 10
let pollInterval: TimeInterval = 2

// Everything below runs on the main thread (the run loop), so no state needs a lock.
var seq: UInt64 = 0
var rootPort: io_connect_t = 0
var pendingSleep: (seq: UInt64, notification: Int)? = nil
var lastOnConsole = true
var lastScreenLocked = false

func write(_ object: [String: Any]) {
    guard var data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else { return }
    data.append(0x0A)
    FileHandle.standardOutput.write(data)
}

func nextSeq() -> UInt64 {
    seq += 1
    return seq
}

func emit(_ event: String) -> UInt64 {
    let n = nextSeq()
    write(["event": event, "seq": n])
    return n
}

/// Release a held sleep: on the broker's ack, or after `ackTimeout`.
func allowSleep(ifSeq n: UInt64) {
    guard let pending = pendingSleep, pending.seq == n else { return }
    pendingSleep = nil
    IOAllowPowerChange(rootPort, pending.notification)
}

// ---- power ------------------------------------------------------------------------------------------------
let powerCallback: IOServiceInterestCallback = { _, _, messageType, messageArgument in
    let notification = Int(bitPattern: messageArgument)
    switch messageType {
    case kMsgCanSystemSleep:
        // Never veto a sleep: answer at once.
        IOAllowPowerChange(rootPort, notification)
    case kMsgSystemWillSleep:
        // A second will-sleep while one is held: release the older one first.
        if let older = pendingSleep { allowSleep(ifSeq: older.seq) }
        let n = emit("will_sleep")
        pendingSleep = (n, notification)
        DispatchQueue.main.asyncAfter(deadline: .now() + ackTimeout) { allowSleep(ifSeq: n) }
    default:
        break
    }
}

func registerPower() -> Bool {
    var notifyPort: IONotificationPortRef?
    var notifier: io_object_t = 0
    rootPort = IORegisterForSystemPower(nil, &notifyPort, powerCallback, &notifier)
    guard rootPort != 0, let port = notifyPort else { return false }
    CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port).takeUnretainedValue(), .commonModes)
    return true
}

// ---- screen lock and console ------------------------------------------------------------------------------
func sessionDictionary() -> [String: Any]? {
    guard let dict = CGSessionCopyCurrentDictionary() else { return nil }
    return dict as? [String: Any]
}

func pollSession() {
    guard let session = sessionDictionary() else { return }
    let onConsole = (session[kCGSessionOnConsoleKey as String] as? Bool) ?? true
    let screenLocked = (session["CGSSessionScreenIsLocked"] as? Bool) ?? false
    if lastOnConsole && !onConsole { _ = emit("left_console") }
    // The distributed notification usually reports the lock first; a repeat is harmless (a lock on a locked vault).
    if !lastScreenLocked && screenLocked { _ = emit("screen_locked") }
    lastOnConsole = onConsole
    lastScreenLocked = screenLocked
}

func registerScreenLock() {
    DistributedNotificationCenter.default().addObserver(
        forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main
    ) { _ in
        lastScreenLocked = true
        _ = emit("screen_locked")
    }
}

// ---- stdin: acknowledgements only -----------------------------------------------------------------------------
func readAcks() {
    Thread.detachNewThread {
        while let line = readLine(strippingNewline: true) {
            guard let data = line.data(using: .utf8),
                  let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  object.count == 1,
                  let n = (object["ack"] as? NSNumber)?.uint64Value
            else { continue }
            DispatchQueue.main.async { allowSleep(ifSeq: n) }
        }
        // The broker closed our stdin: it is gone, so there is nobody to tell. Release a held sleep and leave.
        DispatchQueue.main.async {
            if let pending = pendingSleep { allowSleep(ifSeq: pending.seq) }
            exit(0)
        }
    }
}

// ---- main -------------------------------------------------------------------------------------------------
let arguments = Array(CommandLine.arguments.dropFirst())
if arguments == ["--variant"] {
    print(variant)
    exit(0)
}
#if SESSIONWATCH_TEST
// Test builds only: `--emit <event>` prints that event once after `ready`.
var emitOnce: String? = nil
if arguments.count == 2, arguments[0] == "--emit", ["will_sleep", "screen_locked", "left_console"].contains(arguments[1]) {
    emitOnce = arguments[1]
} else if !arguments.isEmpty {
    FileHandle.standardError.write(Data("usage: credmgr-session-watch [--variant | --emit <event>]\n".utf8))
    exit(2)
}
#else
if !arguments.isEmpty {
    FileHandle.standardError.write(Data("usage: credmgr-session-watch [--variant]\n".utf8))
    exit(2)
}
#endif

signal(SIGPIPE, SIG_DFL) // the broker went away mid-write: end here, as with a closed stdin

let power = registerPower()
let inGuiSession = sessionDictionary() != nil
if inGuiSession {
    registerScreenLock()
    if let session = sessionDictionary() {
        lastOnConsole = (session[kCGSessionOnConsoleKey as String] as? Bool) ?? true
        lastScreenLocked = (session["CGSSessionScreenIsLocked"] as? Bool) ?? false
    }
    Timer.scheduledTimer(withTimeInterval: pollInterval, repeats: true) { _ in pollSession() }
}
write(["ready": ["power": power, "screen_lock": inGuiSession, "console": inGuiSession]])
Timer.scheduledTimer(withTimeInterval: heartbeatInterval, repeats: true) { _ in
    write(["alive": nextSeq()])
}
readAcks()
#if SESSIONWATCH_TEST
if let event = emitOnce {
    // No sleep is held for a test will_sleep: the ack that follows finds nothing to release.
    _ = emit(event)
}
#endif
CFRunLoopRun()
