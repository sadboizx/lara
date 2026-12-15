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

    // SF_IMMUTABLE, set by `chflags schg`.
    private static let schgFlag: UInt32 = 0x0002_0000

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

    // Everything Patch locks with schg once the plists have been emptied.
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
    @State private var schgStatus: [String: String] = [:]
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

                    Button("Check schg Status") {
                        checkschgstatus()
                    }
                    .disabled(!mgr.sbxready || patching)
                } header: {
                    Text("Actions")
                } footer: {
                    Text("Overwrites MobileIdentityData blacklist files with an empty plist, then locks them and the trustd OCSP cache with chflags schg so they cannot be rewritten. Patch clears schg first when re-running.")
                }

                Section {
                    ForEach(lockFiles) { f in
                        HStack {
                            Text(f.name)
                                .font(.system(size: 13, design: .monospaced))
                            Spacer()
                            Text(schgStatus[f.path] ?? "(not checked)")
                                .font(.system(size: 13, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                    }
                } header: {
                    Text("schg Status")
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
                    checkschgstatus()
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

        // A previous Patch run leaves these files schg-locked, which would
        // make the writes below fail. Clear the flag first; files that are
        // not locked (or do not exist yet) need no chflags call at all.
        for f in lockFiles {
            if let failure = setschg(path: f.path, enabled: false) {
                failures.append("\(f.name): \(failure)")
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
            if let failure = setschg(path: f.path, enabled: true) {
                failures.append("\(f.name): \(failure)")
            }
        }

        if failures.isEmpty {
            status = "Patched all files and set schg!"
        } else {
            status = "Finished with failures: \(failures.joined(separator: ", "))"
        }

        loadall()
        checkschgstatus()
    }

    private func checkschgstatus() {
        guard mgr.sbxready else {
            status = "sandbox escape not ready"
            return
        }
        var next: [String: String] = [:]
        for f in lockFiles {
            if let flags = fileflags(path: f.path) {
                let locked = flags & Self.schgFlag != 0
                next[f.path] = String(
                    format: "schg %@ (flags 0x%x)",
                    locked ? "ON" : "OFF",
                    flags
                )
            } else {
                next[f.path] = "(missing)"
            }
        }
        schgStatus = next
    }

    private func fileflags(path: String) -> UInt32? {
        var st = stat()
        guard stat(path, &st) == 0 else {
            return nil
        }
        return st.st_flags
    }

    // Returns nil on success, when the file is missing, or when it already
    // has the requested state. Otherwise returns a failure description.
    // Note that setting or clearing SF_IMMUTABLE normally requires
    // superuser privileges, so this can fail with EPERM even after a
    // sandbox escape; the errno is surfaced to the user either way.
    private func setschg(path: String, enabled: Bool) -> String? {
        guard let flags = fileflags(path: path) else {
            return nil
        }
        let newFlags = enabled ? flags | Self.schgFlag : flags & ~Self.schgFlag
        guard newFlags != flags else {
            return nil
        }
        guard chflags(path, newFlags) == 0 else {
            return "chflags \(enabled ? "schg" : "noschg") failed: errno=\(errno) \(String(cString: strerror(errno)))"
        }
        // Verify the flag actually stuck rather than trusting chflags.
        guard let verified = fileflags(path: path),
              (verified & Self.schgFlag != 0) == enabled else {
            return "chflags \(enabled ? "schg" : "noschg") did not take effect"
        }
        return nil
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
