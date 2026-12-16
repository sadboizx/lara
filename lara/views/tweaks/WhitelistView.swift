//
//  WhitelistView.swift
//  lara
//

import SwiftUI
import Darwin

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
    ]

    private let dbFiles: [wlfile] = [
        .init(name: "ocspcache.sqlite3", path: "/private/var/protected/trustd/private/ocspcache.sqlite3"),
        .init(name: "ocspcache.sqlite3-wal", path: "/private/var/protected/trustd/private/ocspcache.sqlite3-wal"),
        .init(name: "ocspcache.sqlite3-shm", path: "/private/var/protected/trustd/private/ocspcache.sqlite3-shm"),
        .init(name: "mis.db", path: "/private/var/MobileDevice/ProvisioningProfiles/mis.db"),
        .init(name: "mis.db-wal", path: "/private/var/MobileDevice/ProvisioningProfiles/mis.db-wal"),
        .init(name: "mis.db-shm", path: "/private/var/MobileDevice/ProvisioningProfiles/mis.db-shm"),
    ]

    private var allFiles: [wlfile] { plistFiles + dbFiles }

    private let hostsPath = "/private/etc/hosts"
    private let fallbackHostsPath = "/private/var/db/hosts"

    // Thứ tự ưu tiên: myip.com trước, sau đó là OCSP/CRL nếu còn đủ byte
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

    @State private var contents: [String: String] = [:]
    @State private var stateText: [String: String] = [:]
    @State private var hostsStatus: String = "(not checked)"
    @State private var status: String?
    @State private var working = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        loadAll()
                    } label: {
                        if working {
                            HStack {
                                ProgressView()
                                Text("Working...")
                            }
                        } else {
                            Text("Refresh")
                        }
                    }
                    .disabled(!mgr.sbxready || working)

                    Button("Patch (Empty Plist)") {
                        patchAll()
                    }
                    .disabled(!mgr.sbxready || working)
                } header: {
                    Text("Actions")
                } footer: {
                    Text("Ghi đè plist bằng empty plist, zero-fill sqlite cache, và ghi 0.0.0.0 myip.com + :: myip.com (kèm OCSP domains) vào /private/etc/hosts bằng VFS overwrite trong giới hạn kích thước file gốc.")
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

                ForEach(plistFiles) { f in
                    Section {
                        ScrollView {
                            Text(contents[f.path] ?? "(not loaded)")
                                .font(.system(size: 12, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        .frame(minHeight: 100)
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
                    loadAll()
                    refreshState()
                }
            }
        }
    }

    // MARK: - Load / state

    private func loadAll() {
        guard mgr.sbxready else {
            status = "sandbox escape not ready"
            return
        }
        working = true
        defer { working = false }
        var next: [String: String] = [:]
        for f in plistFiles {
            if let data = readData(path: f.path, maxSize: 2 * 1024 * 1024) {
                next[f.path] = render(data: data)
            } else {
                next[f.path] = "(failed to read / missing)"
            }
        }
        contents = next
        updateHostsStatus()
    }

    private func refreshState() {
        var next: [String: String] = [:]
        for f in allFiles {
            var st = stat()
            if stat(f.path, &st) == 0 {
                next[f.path] = "\(st.st_size)B uid \(st.st_uid)"
            } else {
                next[f.path] = "(missing)"
            }
        }
        stateText = next
        updateHostsStatus()
    }

    private func updateHostsStatus() {
        let target = resolveHostsTarget()
        var st = stat()
        if stat(target, &st) == 0 {
            var linkSt = stat()
            let isLink = lstat(hostsPath, &linkSt) == 0 &&
                (linkSt.st_mode & UInt16(S_IFMT)) == UInt16(S_IFLNK)
            hostsStatus = "target=\(target) size=\(st.st_size)B uid=\(st.st_uid) symlink=\(isLink)"
        } else {
            hostsStatus = "missing at \(hostsPath)"
        }
    }

    // MARK: - Patch

    private func patchAll() {
        guard mgr.sbxready else {
            status = "sandbox escape not ready"
            return
        }
        working = true
        defer { working = false }

        var log: [String] = []
        var failures: [String] = []

        // 1. Plists -> padded empty plist
        for f in plistFiles {
            guard let size = fileSize(f.path), size > 0 else {
                failures.append("\(f.name): missing")
                continue
            }
            let data = paddedEmptyPlist(targetSize: size)
            if mgr.vfsready && mgr.vfsoverwritewithdata(target: f.path, data: data) {
                log.append("\(f.name): empty plist (\(size)B)")
            } else {
                let res = sbxwrite(path: f.path, data: data)
                if res.hasPrefix("ok") {
                    log.append("\(f.name): \(res)")
                } else {
                    failures.append("\(f.name): \(res)")
                }
            }
        }

        // 2. SQLite / mis.db -> zero-fill
        for f in dbFiles {
            guard let size = fileSize(f.path), size > 0 else { continue }
            let capped = min(size, 8 * 1024 * 1024)
            let zeros = Data(count: capped)
            if mgr.vfsready && mgr.vfsoverwritewithdata(target: f.path, data: zeros) {
                log.append("\(f.name): zero-filled (\(capped)B)")
            } else {
                failures.append("\(f.name): zero-fill failed")
            }
        }

        // 3. Hosts -> chèn myip.com + OCSP domains trong giới hạn st_size
        if let hostsErr = patchHosts() {
            failures.append("hosts: \(hostsErr)")
        } else {
            log.append("hosts: patched")
        }

        if failures.isEmpty {
            status = "Patched successfully:\n" + log.joined(separator: "\n")
        } else {
            status = "Done with failures:\n" + failures.joined(separator: "\n") + "\n\nOK:\n" + log.joined(separator: "\n")
        }

        loadAll()
        refreshState()
    }

    // MARK: - Hosts

    private func resolveHostsTarget() -> String {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if realpath(hostsPath, &buf) != nil {
            let resolved = String(cString: buf)
            if !resolved.isEmpty {
                return resolved
            }
        }
        if fileSize(fallbackHostsPath) != nil {
            return fallbackHostsPath
        }
        return hostsPath
    }

    private func patchHosts() -> String? {
        let target = resolveHostsTarget()
        guard let origSize = fileSize(target), origSize > 0 else {
            return "cannot stat hosts at \(target)"
        }

        let originalData = readData(path: target, maxSize: 1024 * 1024) ?? Data()
        let originalText = String(data: originalData, encoding: .utf8) ?? ""

        // Tránh ghi đè lại nếu đã có block của mình
        let marker = "# lara-block"
        var baseLines: [String] = []
        let existingLines = originalText.components(separatedBy: .newlines)

        // Giữ các dòng localhost/broadcasthost cần thiết; bỏ comment dài để tiết kiệm byte
        let keepPrefixes = ["127.0.0.1", "255.255.255.255", "::1", "ff00::0", "ff02::1", "ff02::2", "ff02::3"]
        var hasLocalhostV4 = false
        var hasLocalhostV6 = false

        for line in existingLines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix(marker) { continue }
            if trimmed.hasPrefix("#") {
                // Chỉ giữ comment nếu còn chỗ, bỏ comment dài của Apple
                continue
            }
            if trimmed.hasPrefix("127.0.0.1") { hasLocalhostV4 = true }
            if trimmed.hasPrefix("::1") { hasLocalhostV6 = true }

            if keepPrefixes.contains(where: { trimmed.hasPrefix($0) }) {
                baseLines.append(trimmed)
            }
        }

        // Nếu mất localhost thì thêm lại
        if !hasLocalhostV4 {
            baseLines.insert("127.0.0.1 localhost", at: 0)
        }
        if !hasLocalhostV6 {
            baseLines.append("::1 localhost")
        }

        // Dựng danh sách dòng block: ưu tiên 0.0.0.0 myip.com và :: myip.com
        var candidates: [String] = []
        for d in hostsBlockDomains {
            candidates.append("0.0.0.0 \(d)")
        }
        // Thêm bản IPv6 cho myip.com và OCSP nếu đủ chỗ
        for d in hostsBlockDomains {
            candidates.append(":: \(d)")
        }

        // Tính dung lượng: tổng các dòng + newline <= origSize
        var lines = baseLines
        var currentBytes = lines.reduce(0) { $0 + $1.utf8.count + 1 }

        for line in candidates {
            let add = line.utf8.count + 1
            // Chừa 1 byte cuối để pad nếu cần
            if currentBytes + add <= origSize {
                lines.append(line)
                currentBytes += add
            } else {
                break
            }
        }

        var text = lines.joined(separator: "\n") + "\n"

        // Pad bằng dấu cách cho vừa đúng origSize (XML/hosts parser bỏ qua khoảng trắng cuối file)
        if text.utf8.count < origSize {
            let pad = origSize - text.utf8.count
            text += String(repeating: " ", count: pad)
        } else if text.utf8.count > origSize {
            // Cắt bớt dòng cuối nếu vượt
            while text.utf8.count > origSize && !lines.isEmpty {
                lines.removeLast()
                text = lines.joined(separator: "\n") + "\n"
            }
            if text.utf8.count < origSize {
                text += String(repeating: " ", count: origSize - text.utf8.count)
            }
        }

        let payload = Data(text.utf8)
        guard payload.count <= origSize else {
            return "payload \(payload.count)B > orig \(origSize)B"
        }

        if mgr.vfsready && mgr.vfsoverwritewithdata(target: target, data: payload) {
            // Nếu target khác hostsPath, thử ghi thêm hostsPath nếu nó là file thường
            if target != hostsPath, let s2 = fileSize(hostsPath), s2 >= payload.count {
                _ = mgr.vfsoverwritewithdata(target: hostsPath, data: payload)
            }
            return nil
        }

        // Thử fallback POSIX write nếu có quyền
        let res = sbxwrite(path: target, data: payload)
        if res.hasPrefix("ok") {
            return nil
        }

        return "VFS overwrite failed (target=\(target), payload=\(payload.count)B, orig=\(origSize)B)"
    }

    // MARK: - Helpers

    private func fileSize(_ path: String) -> Int? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return Int(st.st_size)
    }

    private func paddedEmptyPlist(targetSize: Int) -> Data {
        let core = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict/></plist>
        """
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
            return "open failed: errno=\(errno) \(String(cString: strerror(errno)))"
        }
        defer { close(fd) }

        let result = data.withUnsafeBytes { ptr in
            write(fd, ptr.baseAddress, ptr.count)
        }
        if result == -1 {
            return "write failed: errno=\(errno) \(String(cString: strerror(errno)))"
        }
        return "ok (\(result) bytes)"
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