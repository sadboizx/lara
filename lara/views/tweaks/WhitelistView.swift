//
//  WhitelistView.swift
//  lara
//
//  Created by ruter on 29.03.26.
//

import SwiftUI
import Darwin

struct WhitelistView: View {
    @ObservedObject private var mgr = laramgr.shared

    // Darwin file flags.
    // UF_IMMUTABLE (uchg): settable/clearable by the file owner without root.
    // SF_IMMUTABLE (schg): requires effective UID 0.
    private static let ufImmutable: UInt32 = 0x0000_0002
    private static let sfImmutable: UInt32 = 0x0002_0000
    private static let lockMask: UInt32 = ufImmutable | sfImmutable

    private struct wlfile: Identifiable {
        let id = UUID()
        let name: String
        let path: String
    }

    private let files: [wlfile] = [
        .init(name: "Rejections.plist", path: "/private/var/db/MobileIdentityData/Rejections.plist"),
        .init(name: "AuthListBannedUpps.plist", path: "/private/var/db/MobileIdentityData/AuthListBannedUpps.plist"),
        .init(name: "AuthListBannedCdHashes.plist", path: "/private/var/db/MobileIdentityData/AuthListBannedCdHashes.plist"),
        .init(name: "Indeterminates.plist", path: "/private/var/db/MobileIdentityData/Indeterminates.plist"),
    ]

    // Everything Patch locks once the plists have been emptied.
    // The OCSP cache is a SQLite database, so its -wal/-shm sidecars are
    // locked too when they exist; they are never written to here.
    private var lockFiles: [wlfile] {
        files + [
            .init(name: "ocspcache.sqlite3", path: "/private/var/protected/trustd/private/ocspcache.sqlite3"),
            .init(name: "ocspcache.sqlite3-wal", path: "/private/var/protected/trustd/private/ocspcache.sqlite3-wal"),
            .init(name: "ocspcache.sqlite3-shm", path: "/private/var/protected/trustd/private/ocspcache.sqlite3-shm"),
        ]
    }

    @State private var contents: [String: String] = [:]
    @State private var lockStatus: [String: String] = [:]
    @State private var status: String?
    @State private var patching = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        loadall()
                    } label: {
                        if patching {
                            HStack {
                                ProgressView()
                                Text("Working...")
                            }
                        } else {
                            Text("Refresh")
                        }
                    }
                    .disabled(!mgr.sbxready || patching)

                    Button("Patch (Empty Plist)") {
                        patchall()
                    }
                    .disabled(!mgr.sbxready || patching)

                    Button("Check Lock Status") {
                        checklockstatus()
                    }
                    .disabled(!mgr.sbxready || patching)
                } header: {
                    Text("Actions")
                } footer: {
                    Text("Overwrites MobileIdentityData blacklist files with an empty plist, then locks them and the trustd OCSP cache with chflags. If running as root it sets SF_IMMUTABLE (schg); otherwise it sets UF_IMMUTABLE (uchg), which the file owner can apply without root. Patch clears both lock bits before rewriting.")
                }

                Section {
                    ForEach(lockFiles) { f in
                        HStack {
                            Text(f.name)
                                .font(.system(size: 13, design: .monospaced))
                            Spacer()
                            Text(lockStatus[f.path] ?? "(not checked)")
                                .font(.system(size: 13, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                    }
                } header: {
                    Text("Lock Status")
                }

                ForEach(files) { f in
                    Section {
                        ScrollView {
                            Text(contents[f.path] ?? "(not loaded)")
                                .font(.system(size: 13, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        .frame(minHeight: 120)
                    } header: {
                        Text(f.name)
                    } footer: {
                        Text(f.path)
                    }
                }
            }
            .navigationTitle("Whitelist")
            .alert("Status", isPresented: .constant(status != nil)) {
                Button("OK") { status = nil }
            } message: {
                Text(status ?? "")
            }
            .onAppear {
                if mgr.sbxready {
                    loadall()
                    checklockstatus()
                }
            }
        }
    }

    private func loadall() {
        guard mgr.sbxready else {
            status = "sandbox escape not ready"
            return
        }
        patching = true
        defer { patching = false }
        var next: [String: String] = [:]
        for f in files {
            guard let data = sbxread(path: f.path, maxSize: 2 * 1024 * 1024) else {
                next[f.path] = "(failed to read)"
                continue
            }
            next[f.path] = render(data: data)
        }
        contents = next
    }

    private func patchall() {
        guard mgr.sbxready else {
            status = "sandbox escape not ready"
            return
        }
        patching = true
        defer { patching = false }

        guard let data = try? PropertyListSerialization.data(
            fromPropertyList: [:],
            format: .xml,
            options: 0
        ) else {
            status = "failed to build empty plist"
            return
        }

        var failures: [String] = []

        // Clear any previous lock first. If the file is schg-locked and we
        // are not root this can fail; the write path may still succeed via
        // VFS, but the failure is reported.
        for f in lockFiles {
            if let failure = setlock(path: f.path, enabled: false) {
                failures.append("\(f.name) unlock: \(failure)")
            }
        }

        for f in files {
            let result = sbxwrite(path: f.path, data: data)
            if !result.hasPrefix("ok") {
                failures.append("\(f.name): \(result)")
            }
        }

        // Lock everything again, including the OCSP cache, so trustd and
        // MobileIdentityData cannot repopulate the blacklist.
        for f in lockFiles {
            if let failure = setlock(path: f.path, enabled: true) {
                failures.append("\(f.name) lock: \(failure)")
            }
        }

        if failures.isEmpty {
            status = "Patched all files and locked with chflags!"
        } else {
            status = "Finished with failures: \(failures.joined(separator: ", "))"
        }

        loadall()
        checklockstatus()
    }

    private func checklockstatus() {
        guard mgr.sbxready else {
            status = "sandbox escape not ready"
            return
        }
        var next: [String: String] = [:]
        for f in lockFiles {
            if let st = statInfo(path: f.path) {
                next[f.path] = describeLock(flags: st.st_flags, uid: st.st_uid)
            } else {
                next[f.path] = "(missing)"
            }
        }
        lockStatus = next
    }

    private func statInfo(path: String) -> stat? {
        var st = stat()
        guard stat(path, &st) == 0 else {
            return nil
        }
        return st
    }

    private func describeLock(flags: UInt32, uid: uid_t) -> String {
        let sf = (flags & Self.sfImmutable) != 0
        let uf = (flags & Self.ufImmutable) != 0
        let state: String
        if sf {
            state = "schg ON"
        } else if uf {
            state = "uchg ON"
        } else {
            state = "unlocked"
        }
        return "\(state) (0x\(String(flags, radix: 16)), uid \(uid))"
    }

    private func flagName(_ flag: UInt32) -> String {
        if flag == Self.sfImmutable { return "schg" }
        if flag == Self.ufImmutable { return "uchg" }
        return "0x\(String(flag, radix: 16))"
    }

    private func applyFlag(path: String, flag: UInt32) -> String? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        let flags = st.st_flags
        if (flags & flag) != 0 { return nil }

        let newFlags = flags | flag
        if chflags(path, newFlags) != 0 {
            let e = errno
            return "errno=\(e) \(String(cString: strerror(e)))"
        }

        var vst = stat()
        if stat(path, &vst) == 0, (vst.st_flags & flag) == 0 {
            return "did not take effect (flags=0x\(String(vst.st_flags, radix: 16)))"
        }
        return nil
    }

    // Returns nil on success, when the file is missing, or when it is
    // already in the requested state. Otherwise returns a failure string.
    //
    // On Darwin, SF_IMMUTABLE (schg) requires euid 0. UF_IMMUTABLE (uchg)
    // can be applied by the file owner without root, so non-root processes
    // use uchg and root uses schg.
    private func setlock(path: String, enabled: Bool) -> String? {
        var st = stat()
        guard stat(path, &st) == 0 else {
            return nil
        }

        if enabled {
            if (st.st_flags & Self.lockMask) != 0 {
                return nil
            }

            let preferred: UInt32 = (geteuid() == 0) ? Self.sfImmutable : Self.ufImmutable
            if let err = applyFlag(path: path, flag: preferred) {
                let fallback: UInt32 = (preferred == Self.sfImmutable) ? Self.ufImmutable : Self.sfImmutable
                if let err2 = applyFlag(path: path, flag: fallback) {
                    var cur = st
                    if stat(path, &cur) != 0 { cur = st }
                    return "chflags \(flagName(preferred)) failed: \(err); fallback \(flagName(fallback)) failed: \(err2) [euid=\(geteuid()), file uid=\(cur.st_uid), flags=0x\(String(cur.st_flags, radix: 16))]"
                }
            }
            return nil
        } else {
            let newFlags = st.st_flags & ~Self.lockMask
            if newFlags == st.st_flags {
                return nil
            }
            if chflags(path, newFlags) != 0 {
                let e = errno
                return "chflags nolock failed: errno=\(e) \(String(cString: strerror(e))) [euid=\(geteuid()), file uid=\(st.st_uid), flags=0x\(String(st.st_flags, radix: 16))]"
            }
            var vst = stat()
            if stat(path, &vst) == 0, (vst.st_flags & Self.lockMask) != 0 {
                return "chflags nolock did not clear all lock bits (flags=0x\(String(vst.st_flags, radix: 16)))"
            }
            return nil
        }
    }

    private func sbxread(path: String, maxSize: Int) -> Data? {
        do {
            let url = URL(fileURLWithPath: path)
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            if data.count > maxSize {
                return data.prefix(maxSize)
            }
            return data
        } catch {
            return nil
        }
    }

    private func sbxwrite(path: String, data: Data) -> String {
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if fd == -1 {
            return vfsfallback(path: path, data: data, reason: "open failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }
        defer { close(fd) }

        let result = data.withUnsafeBytes { ptr in
            write(fd, ptr.baseAddress, ptr.count)
        }

        if result == -1 {
            return vfsfallback(path: path, data: data, reason: "write failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }

        return "ok (\(result) bytes)"
    }

    private func vfsfallback(path: String, data: Data, reason: String) -> String {
        guard mgr.vfsready else {
            return reason + " | vfs not ready"
        }
        let ok = mgr.vfsoverwritewithdata(target: path, data: data)
        return ok ? "ok (vfs overwrite)" : reason + " | vfs overwrite failed"
    }

    private func render(data: Data) -> String {
        if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
           let xmlData = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
           let xml = String(data: xmlData, encoding: .utf8) {
            return xml
        }

        if let s = String(data: data, encoding: .utf8) {
            return s
        }

        let maxBytes = min(data.count, 4096)
        let hex = data.prefix(maxBytes).map { String(format: "%02x", $0) }.joined(separator: " ")
        if data.count > maxBytes {
            return hex + "\n... (\(data.count) bytes total)"
        }
        return hex
    }
}