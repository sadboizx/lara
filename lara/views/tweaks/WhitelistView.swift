//
//  WhitelistView.swift
//  lara
//

import SwiftUI
import Darwin

// MARK: - KRW root (ucred elevation)

enum KRWRoot {
    // XNU 64-bit ucred layout (iOS 16+):
    // 0x00 cr_link (16)
    // 0x10 cr_ref  (8)
    // 0x18 cr_uid  (4)  <- uidOff
    // 0x1c cr_ruid (4)
    // 0x20 cr_svuid (4)
    // 0x24 cr_gid  (4)
    // 0x28 cr_rgid (4)
    // 0x2c cr_svgid (4)
    static let uidOff: UInt64 = 0x18

    static func elevate(_ mgr: laramgr) -> String {
        guard mgr.dsready else { return "ds not ready — run DarkSword exploit first" }
        if geteuid() == 0 { return "already root (euid=0)" }

        let proc = ds_get_our_proc()
        guard proc != 0 else { return "ds_get_our_proc() returned 0" }

        var credAddr: UInt64 = 0
        let offsets = stride(from: UInt64(0x80), through: UInt64(0x600), by: 8)

        // Pass 1: khớp cả cr_uid và cr_ruid == 501
        for off in offsets {
            let c = mgr.kread64(address: proc + off)
            guard c > 0xFFFFFF8000000000 else { continue }
            let uid = mgr.kread32(address: c + uidOff)
            let ruid = mgr.kread32(address: c + uidOff + 4)
            if uid == 501 && ruid == 501 {
                credAddr = c
                break
            }
        }

        // Pass 2: chỉ cần cr_uid == 501
        if credAddr == 0 {
            for off in offsets {
                let c = mgr.kread64(address: proc + off)
                guard c > 0xFFFFFF8000000000 else { continue }
                if mgr.kread32(address: c + uidOff) == 501 {
                    credAddr = c
                    break
                }
            }
        }

        guard credAddr != 0 else {
            return "ucred not found in proc scan (0x\(String(proc, radix: 16)))"
        }

        for i in 0..<6 {
            mgr.kwrite32(address: credAddr + uidOff + UInt64(i) * 4, value: 0)
        }

        return "ucred=0x\(String(credAddr, radix: 16)) patched → euid=\(geteuid()) uid=\(getuid())"
    }
}

struct WhitelistView: View {
    @ObservedObject private var mgr = laramgr.shared

    private struct wlfile: Identifiable {
        let id = UUID()
        let name: String
        let path: String
    }

    private let plistFiles: [wlfile] = [
        .init(name: "Rejections.plist", path: "/private/var/db/MobileIdentityData/Rejections.plist"),
        .init(name: "AuthListBannedUpps.plist", path: "/private/var/db/MobileIdentityData/AuthListBannedUpps.plist"),
        .init(name: "AuthListBannedCdHashes.plist", path: "/private/var/db/MobileIdentityData/AuthListBannedCdHashes.plist"),
        .init(name: "Indeterminates.plist", path: "/private/var/db/MobileIdentityData/Indeterminates.plist"),
        .init(name: "bloomfilter.plist", path: "/private/var/db/MobileIdentityData/bloomfilter.plist"),
        .init(name: "AGP.plist", path: "/private/var/db/MobileIdentityData/AGP.plist"),
    ]

    private let sqliteFiles: [wlfile] = [
        .init(name: "mis.db", path: "/private/var/MobileDevice/ProvisioningProfiles/mis.db"),
        .init(name: "mis.db-wal", path: "/private/var/MobileDevice/ProvisioningProfiles/mis.db-wal"),
        .init(name: "mis.db-shm", path: "/private/var/MobileDevice/ProvisioningProfiles/mis.db-shm"),
        .init(name: "LaunchWarning.db", path: "/private/var/db/MobileIdentityData/LaunchWarning.db"),
        .init(name: "LaunchWarning.db-wal", path: "/private/var/db/MobileIdentityData/LaunchWarning.db-wal"),
        .init(name: "LaunchWarning.db-shm", path: "/private/var/db/MobileIdentityData/LaunchWarning.db-shm"),
        .init(name: "ocspcache.sqlite3", path: "/private/var/protected/trustd/private/ocspcache.sqlite3"),
        .init(name: "ocspcache.sqlite3-wal", path: "/private/var/protected/trustd/private/ocspcache.sqlite3-wal"),
        .init(name: "ocspcache.sqlite3-shm", path: "/private/var/protected/trustd/private/ocspcache.sqlite3-shm"),
    ]

    private let bloomFiles: [wlfile] = [
        .init(name: "bloomfilter.bin", path: "/private/var/db/MobileIdentityData/bloomfilter.bin"),
    ]

    private var lockableFiles: [wlfile] { plistFiles }
    private var allFiles: [wlfile] { plistFiles + sqliteFiles + bloomFiles }

    private let hostsPath = "/private/etc/hosts"
    private let fallbackHostsPath = "/private/var/db/hosts"

    private let hostsBlockDomains: [String] = [
        "myip.com",
        "ocsp.apple.com",
        "ocsp2.apple.com",
        "valid.apple.com",
        "crl.apple.com",
        "ppq.apple.com",
        "gs.apple.com",
        "gsp-ssl.ls.apple.com",
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com"
    ]

    private static let sfImmutable: UInt32 = 0x0002_0000
    private static let ufImmutable: UInt32 = 0x0000_0002

    @State private var stateText: [String: String] = [:]
    @State private var status: String?
    @State private var working = false
    @State private var hostsStatus: String = "(not checked)"

    var body: some View {
        NavigationStack {
            List {
                Section {
                    infoRow("euid", "\(geteuid())")
                    infoRow("dsready", "\(mgr.dsready)")
                    infoRow("sbxready", "\(mgr.sbxready)")
                    infoRow("vfsready", "\(mgr.vfsready)")
                    infoRow("rcready", "\(mgr.rcready)")
                } header: {
                    Text("State")
                }

                Section {
                    actionButton("0. Escalate Root (KRW ucred)") {
                        runSafe {
                            let msg = KRWRoot.elevate(mgr)
                            status = msg
                            refreshState()
                        }
                    }
                    actionButton("1. Sandbox Elevate (sbx_elevate)") {
                        runSafe {
                            mgr.sbxelevate()
                            status = "sbx_elevate() called; wait 0.5s then re-check sbxready"
                        }
                    }
                    actionButton("1b. apfs_own plists → 501:501") {
                        runSafe {
                            var out: [String] = []
                            for f in allFiles where fileExists(f.path) {
                                let ok = mgr.apfsown(path: f.path, uid: 501, gid: 501)
                                out.append("\(f.name): \(ok ? "uid=501" : "fail")")
                            }
                            status = out.joined(separator: "\n")
                            refreshState()
                        }
                    }
                } header: {
                    Text("Privilege")
                } footer: {
                    Text("KRWRoot.elevate() patch ucred của tiến trình hiện tại qua kread/kwrite. sbx_elevate() chỉ nới sandbox. apfs_own dùng apfs_own() C của lara.")
                }

                Section {
                    actionButton("2. chflags schg (no mkdir, no watchdog)") {
                        runSafe { applyChflags(flag: Self.sfImmutable, name: "schg") }
                    }
                    actionButton("3. chflags uchg (no mkdir, no watchdog)") {
                        runSafe { applyChflags(flag: Self.ufImmutable, name: "uchg") }
                    }
                    actionButton("4. Clear flags (nouchg/noschg)") {
                        runSafe { clearChflags() }
                    }
                    actionButton("5. Directory Overwrite (unlink + mkdir)") {
                        runSafe { directoryOverwrite() }
                    }
                } header: {
                    Text("Filesystem")
                } footer: {
                    Text("chflags chỉ đổi cờ trên file — không tạo thư mục, không bật watchdog. Directory Overwrite xóa file rồi mkdir thư mục cùng tên (cần euid=0 hoặc sandbox không chặn).")
                }

                Section {
                    actionButton("6. Zero Page (first page) — sqlite + bloom") {
                        runSafe { zeroTargets(whole: false) }
                    }
                    actionButton("7. Zero File (whole) — sqlite + bloom") {
                        runSafe { zeroTargets(whole: true) }
                    }
                    actionButton("8. Patch Hosts (myip.com + OCSP)") {
                        runSafe {
                            if let err = patchHosts() {
                                status = "hosts: \(err)"
                            } else {
                                status = "hosts: patched"
                            }
                            updateHostsStatus()
                        }
                    }
                    actionButton("9. Patch Empty Plist (padded, no chflags)") {
                        runSafe { patchEmptyPlists() }
                    }
                } header: {
                    Text("VFS / Hosts")
                } footer: {
                    Text("Zero page dùng vfszeropage(dumb:false), zero file dùng vfszeropage(dumb:true). Patch Empty Plist ghi padded empty plist đúng st_size, không set chflags.")
                }

                Section {
                    actionButton("10. RemoteCall → trustd (init only)") {
                        runSafe { testRemoteCall(process: "trustd") }
                    }
                    actionButton("11. RemoteCall → mobile_identity_service") {
                        runSafe { testRemoteCall(process: "mobile_identity_service") }
                    }
                } header: {
                    Text("RemoteCall")
                } footer: {
                    Text("Chỉ test khởi tạo RemoteCall và gọi getpid/getuid. Muốn truyền path string vào daemon cần vm_write sang process đích (chưa có trong laramgr).")
                }

                Section {
                    ForEach(allFiles) { f in
                        HStack {
                            Text(f.name)
                                .font(.system(size: 12, design: .monospaced))
                            Spacer()
                            Text(stateText[f.path] ?? "(unknown)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                    }
                } header: {
                    Text("Targets")
                }

                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(hostsPath)
                            .font(.system(size: 12, design: .monospaced))
                        Text(hostsStatus)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.secondary)
                    }
                } header: {
                    Text("Hosts Status")
                }
            }
            .navigationTitle("Whitelist")
            .alert("Result", isPresented: .constant(status != nil)) {
                Button("OK") { status = nil }
            } message: {
                Text(status ?? "")
            }
            .onAppear {
                refreshState()
                updateHostsStatus()
            }
        }
    }

    // MARK: - UI helpers

    private func infoRow(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 12, design: .monospaced))
            Spacer()
            Text(v).font(.system(size: 12, design: .monospaced)).foregroundColor(.secondary)
        }
    }

    private func actionButton(_ title: String, _ action: @escaping () -> Void) -> some View {
        Button {
            runSafe(action)
        } label: {
            HStack {
                if working { ProgressView().scaleEffect(0.8) }
                Text(title)
            }
        }
        .disabled(working)
    }

    private func runSafe(_ block: @escaping () -> Void) {
        working = true
        DispatchQueue.global(qos: .userInitiated).async {
            block()
            DispatchQueue.main.async {
                working = false
            }
        }
    }

    // MARK: - State

    private func refreshState() {
        var next: [String: String] = [:]
        for f in allFiles {
            var st = stat()
            if stat(f.path, &st) == 0 {
                let kind = (st.st_mode & UInt16(S_IFMT)) == UInt16(S_IFDIR) ? "DIR" : "FILE"
                next[f.path] = "\(kind) \(st.st_size)B uid \(st.st_uid) flags 0x\(String(st.st_flags, radix: 16))"
            } else {
                next[f.path] = "(missing)"
            }
        }
        stateText = next
    }

    private func updateHostsStatus() {
        let target = resolveHostsTarget()
        var st = stat()
        if stat(target, &st) == 0 {
            hostsStatus = "target=\(target) size=\(st.st_size)B uid=\(st.st_uid)"
        } else {
            hostsStatus = "missing at \(hostsPath)"
        }
    }

    // MARK: - chflags

    private func applyChflags(flag: UInt32, name: String) {
        var out: [String] = []
        out.append("euid=\(geteuid()) uid=\(getuid())")
        for f in lockableFiles where fileExists(f.path) {
            var st = stat()
            guard stat(f.path, &st) == 0 else {
                out.append("\(f.name): stat fail")
                continue
            }
            let newFlags = st.st_flags | flag
            if chflags(f.path, newFlags) == 0 {
                out.append("\(f.name): \(name) OK")
            } else {
                out.append("\(f.name): errno=\(errno) \(String(cString: strerror(errno)))")
            }
        }
        status = out.joined(separator: "\n")
        refreshState()
    }

    private func clearChflags() {
        var out: [String] = []
        for f in lockableFiles where fileExists(f.path) {
            var st = stat()
            guard stat(f.path, &st) == 0 else { continue }
            let newFlags = st.st_flags & ~(Self.sfImmutable | Self.ufImmutable)
            if chflags(f.path, newFlags) == 0 {
                out.append("\(f.name): cleared")
            } else {
                out.append("\(f.name): errno=\(errno) \(String(cString: strerror(errno)))")
            }
        }
        status = out.joined(separator: "\n")
        refreshState()
    }

    // MARK: - Directory overwrite

    private func directoryOverwrite() {
        var out: [String] = []
        out.append("euid=\(geteuid()) uid=\(getuid())")
        for f in lockableFiles {
            guard fileExists(f.path) else { continue }
            var st = stat()
            guard stat(f.path, &st) == 0 else { continue }
            if (st.st_mode & UInt16(S_IFMT)) == UInt16(S_IFDIR) {
                out.append("\(f.name): already DIR")
                continue
            }
            // unlock nếu có
            _ = chflags(f.path, st.st_flags & ~(Self.sfImmutable | Self.ufImmutable))
            if unlink(f.path) != 0 {
                out.append("\(f.name): unlink errno=\(errno) \(String(cString: strerror(errno)))")
                continue
            }
            if mkdir(f.path, 0o755) != 0 {
                out.append("\(f.name): mkdir errno=\(errno) \(String(cString: strerror(errno)))")
                continue
            }
            _ = chflags(f.path, Self.sfImmutable)
            out.append("\(f.name): DIR created + schg")
        }
        status = out.joined(separator: "\n")
        refreshState()
    }

    // MARK: - VFS zero

    private func zeroTargets(whole: Bool) {
        guard mgr.vfsready else { status = "vfs not ready"; return }
        var out: [String] = []
        for f in sqliteFiles + bloomFiles where fileExists(f.path) {
            let ok = mgr.vfszeropage(at: f.path, dumb: whole)
            out.append("\(f.name): \(ok ? "zeroed (\(whole ? "file" : "page"))" : "failed")")
        }
        status = out.joined(separator: "\n")
        refreshState()
    }

    // MARK: - Empty plist

    private func patchEmptyPlists() {
        guard mgr.vfsready else { status = "vfs not ready"; return }
        var out: [String] = []
        for f in plistFiles where fileExists(f.path) {
            guard let size = fileSize(f.path), size > 0 else { continue }
            let data = paddedEmptyPlist(targetSize: size)
            if mgr.vfsoverwritewithdata(target: f.path, data: data) {
                out.append("\(f.name): empty plist (\(size)B)")
            } else {
                out.append("\(f.name): vfs overwrite failed")
            }
        }
        status = out.joined(separator: "\n")
        refreshState()
    }

    // MARK: - Hosts

    private func resolveHostsTarget() -> String {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if realpath(hostsPath, &buf) != nil {
            let resolved = String(cString: buf)
            if !resolved.isEmpty { return resolved }
        }
        if fileExists(fallbackHostsPath) { return fallbackHostsPath }
        return hostsPath
    }

    private func patchHosts() -> String? {
        let target = resolveHostsTarget()
        guard let origSize = fileSize(target), origSize > 0 else {
            return "cannot stat hosts at \(target)"
        }

        let originalData = readData(path: target, maxSize: 1024 * 1024) ?? Data()
        let originalText = String(data: originalData, encoding: .utf8) ?? ""

        var baseLines: [String] = []
        let keepPrefixes = ["127.0.0.1", "255.255.255.255", "::1", "ff00::0", "ff02::1", "ff02::2", "ff02::3"]
        var hasV4 = false, hasV6 = false

        for line in originalText.components(separatedBy: .newlines) {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.isEmpty || t.hasPrefix("#") { continue }
            if t.hasPrefix("127.0.0.1") { hasV4 = true }
            if t.hasPrefix("::1") { hasV6 = true }
            if keepPrefixes.contains(where: { t.hasPrefix($0) }) { baseLines.append(t) }
        }
        if !hasV4 { baseLines.insert("127.0.0.1 localhost", at: 0) }
        if !hasV6 { baseLines.append("::1 localhost") }

        var candidates: [String] = []
        for d in hostsBlockDomains { candidates.append("0.0.0.0 \(d)") }
        for d in hostsBlockDomains { candidates.append(":: \(d)") }

        var lines = baseLines
        var bytes = lines.reduce(0) { $0 + $1.utf8.count + 1 }
        for line in candidates {
            let add = line.utf8.count + 1
            if bytes + add <= origSize { lines.append(line); bytes += add } else { break }
        }

        var text = lines.joined(separator: "\n") + "\n"
        if text.utf8.count < origSize {
            text += String(repeating: " ", count: origSize - text.utf8.count)
        }
        let payload = Data(text.utf8)
        guard payload.count <= origSize else {
            return "payload \(payload.count)B > orig \(origSize)B"
        }

        if mgr.vfsready && mgr.vfsoverwritewithdata(target: target, data: payload) {
            return nil
        }
        let res = sbxwrite(path: target, data: payload)
        return res.hasPrefix("ok") ? nil : "VFS overwrite failed (\(res))"
    }

    // MARK: - RemoteCall

    private func testRemoteCall(process: String) {
        if mgr.rcready && mgr.sbProc != nil {
            let pid = mgr.rccall(name: "getpid", args: [], timeout: 200)
            let uid = mgr.rccall(name: "getuid", args: [], timeout: 200)
            status = "rc already ready on \(process); getpid=\(pid) getuid=\(uid)"
            return
        }
        mgr.rcinit(process: process, migbypass: false) { ok in
            DispatchQueue.main.async {
                if ok {
                    let pid = mgr.rccall(name: "getpid", args: [], timeout: 200)
                    let uid = mgr.rccall(name: "getuid", args: [], timeout: 200)
                    self.status = "rc init OK on \(process); getpid=\(pid) getuid=\(uid)"
                } else {
                    self.status = "rc init failed: \(mgr.rcLastError ?? "unknown")"
                }
            }
        }
    }

    // MARK: - helpers

    private func fileExists(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0
    }

    private func fileSize(_ path: String) -> Int? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return Int(st.st_size)
    }

    private func paddedEmptyPlist(targetSize: Int) -> Data {
        let core = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict/></plist>"
        var s = core
        if targetSize > core.utf8.count {
            s += String(repeating: " ", count: targetSize - core.utf8.count)
        }
        return Data(s.utf8)
    }

    private func readData(path: String, maxSize: Int) -> Data? {
        do {
            let url = URL(fileURLWithPath: path)
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            return data.count > maxSize ? data.prefix(maxSize) : data
        } catch { return nil }
    }

    private func sbxwrite(path: String, data: Data) -> String {
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if fd == -1 {
            return "open failed: errno=\(errno) \(String(cString: strerror(errno)))"
        }
        defer { close(fd) }
        let result = data.withUnsafeBytes { ptr in write(fd, ptr.baseAddress, ptr.count) }
        if result == -1 {
            return "write failed: errno=\(errno) \(String(cString: strerror(errno)))"
        }
        return "ok (\(result) bytes)"
    }
}