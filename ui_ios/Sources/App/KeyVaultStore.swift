// 中文模块说明：iOS 端本机私钥账本（key_vault_index.json）与多账号分区隔离存储
import CryptoKit
import Foundation
import UIKit

/// 单条本机加密私钥账本元数据（严禁写入私钥明文或口令）。
struct KeyVaultEntry: Codable {
    var key_id: String
    var server_authority: String
    var account_login: String
    var application_id: String
    var certificate_ids: [String]
    var pubkey_fp: String
    var suite: String
    var key_file: String
    var source: String
    var created_at: String
}

private struct KeyVaultIndex: Codable {
    var version: Int = 1
    var entries: [KeyVaultEntry] = []
}

/// 复用 AppSettingsStore 的 Keychain AES-256-GCM 密钥实现多账号分区隔离与统一私钥账本。
final class KeyVaultStore {

    private let settingsStore: AppSettingsStore
    private let lock = NSLock()
    private let indexURL: URL

    init(settingsStore: AppSettingsStore) {
        self.settingsStore = settingsStore
        var url = URL(fileURLWithPath: settingsStore.defaultOutDir, isDirectory: true)
            .appendingPathComponent("key_vault_index.json")
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
        self.indexURL = url
    }

    static func generateUuidV4() -> String {
        return UUID().uuidString.lowercased()
    }

    /// 线程安全读取系统设备名作为默认设备显示名。
    static func defaultDeviceName() -> String {
        let raw: String
        if Thread.isMainThread {
            raw = UIDevice.current.name
        } else {
            raw = DispatchQueue.main.sync { UIDevice.current.name }
        }
        let norm = normalizeDeviceName(raw)
        return norm.isEmpty ? "iPhone" : norm
    }

    /// 清洗本机设备名称（去除控制字符、首尾空白、按 UTF-8 安全截断至 <= 120 字节）。
    static func normalizeDeviceName(_ raw: String?) -> String {
        guard let raw = raw, !raw.isEmpty else { return "" }
        var out = ""
        var bytes = 0
        for ch in raw {
            if let v = ch.unicodeScalars.first?.value, (v < 0x20 || v == 0x7F) { continue }
            let blen = String(ch).utf8.count
            if bytes + blen > 120 { break }
            out.append(ch)
            bytes += blen
        }
        return out.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// 从 HTTPS URL 提取规范化小写 host:port 作为服务器分区标识。
    static func serverAuthority(_ serverUrl: String) -> String {
        guard let comps = URLComponents(string: serverUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
              let host = comps.host?.lowercased(), !host.isEmpty else {
            return serverUrl.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }
        let port = comps.port ?? 443
        return "\(host):\(port)"
    }

    /// 计算输入字符串 SHA-256 小写十六进制前 16 位作为安全目录名。
    static func sha256Hex16(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    private static func safeSegment(_ raw: String) -> String {
        let ok = !raw.isEmpty && raw.count <= 64 && !raw.contains("..") &&
            raw.allSatisfy { ch in
                ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "_" || ch == ":" || ch == "-")
            }
        return ok ? raw : sha256Hex16(raw)
    }

    private static func nowIsoUtc() -> String {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        return fmt.string(from: Date())
    }

    func accountBaseDir(outDir: String, serverAuth: String, accountLogin: String) -> URL {
        let srvHash = Self.sha256Hex16(serverAuth.lowercased())
        let accHash = Self.sha256Hex16(accountLogin.lowercased())
        let url = URL(fileURLWithPath: outDir, isDirectory: true)
            .appendingPathComponent("accounts", isDirectory: true)
            .appendingPathComponent(srvHash, isDirectory: true)
            .appendingPathComponent(accHash, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func accountKeysDir(outDir: String, serverAuth: String, accountLogin: String) -> URL {
        let url = accountBaseDir(outDir: outDir, serverAuth: serverAuth, accountLogin: accountLogin)
            .appendingPathComponent("keys", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func accountCertsDir(outDir: String, serverAuth: String, accountLogin: String, id: String) -> URL {
        let seg = Self.safeSegment(id.isEmpty ? "default" : id)
        let url = accountBaseDir(outDir: outDir, serverAuth: serverAuth, accountLogin: accountLogin)
            .appendingPathComponent("certs", isDirectory: true)
            .appendingPathComponent(seg, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func accountAsDir(outDir: String, serverAuth: String, accountLogin: String) -> URL {
        let url = accountBaseDir(outDir: outDir, serverAuth: serverAuth, accountLogin: accountLogin)
            .appendingPathComponent("as_certs", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func voucherKeysDir(outDir: String) -> URL {
        let url = URL(fileURLWithPath: outDir, isDirectory: true)
            .appendingPathComponent("voucher", isDirectory: true)
            .appendingPathComponent("keys", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func voucherCertsDir(outDir: String, id: String) -> URL {
        let seg = Self.safeSegment(id.isEmpty ? "default" : id)
        let url = URL(fileURLWithPath: outDir, isDirectory: true)
            .appendingPathComponent("voucher", isDirectory: true)
            .appendingPathComponent("certs", isDirectory: true)
            .appendingPathComponent(seg, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// 使用 Keychain AES-GCM 加密归档临时明文私钥、擦除源文件并写入统一账本。
    func archiveAndRecord(
        targetKeysDir: URL,
        srcPlainKeyURL: URL,
        serverAuth: String,
        accountLogin: String,
        applicationId: String,
        certificateId: String,
        pubkeyFp: String,
        suite: String,
        source: String
    ) -> String {
        guard FileManager.default.fileExists(atPath: srcPlainKeyURL.path),
              var plain = try? Data(contentsOf: srcPlainKeyURL),
              let cipher = settingsStore.encryptBytes(plain) else {
            return ""
        }
        plain.resetBytes(in: 0..<plain.count)

        let keyId = Self.generateUuidV4()
        try? FileManager.default.createDirectory(at: targetKeysDir, withIntermediateDirectories: true)
        let dst = targetKeysDir.appendingPathComponent("\(keyId).der.enc")
        do {
            try cipher.write(to: dst, options: [.atomic, .completeFileProtection])
            settingsStore.secureDelete(srcPlainKeyURL)
        } catch {
            return ""
        }

        lock.lock()
        defer { lock.unlock() }
        var idx = loadIndexLocked()
        idx.entries.append(KeyVaultEntry(
            key_id: keyId,
            server_authority: serverAuth.lowercased(),
            account_login: accountLogin.lowercased(),
            application_id: applicationId,
            certificate_ids: certificateId.isEmpty ? [] : [certificateId],
            pubkey_fp: pubkeyFp,
            suite: suite,
            key_file: dst.path,
            source: source,
            created_at: Self.nowIsoUtc()
        ))
        saveIndexLocked(idx)
        return dst.path
    }

    /// 按 (serverAuth, accountLogin) 分区优先匹配可用加密私钥（返回 keyFile 与 keyId）。
    func resolveKey(
        serverAuth: String,
        accountLogin: String,
        applicationId: String,
        certificateId: String,
        pubkeyFp: String
    ) -> (String, String)? {
        let srvLow = serverAuth.lowercased()
        let accLow = accountLogin.lowercased()
        let fpLow = pubkeyFp.lowercased()

        lock.lock()
        defer { lock.unlock() }
        let entries = loadIndexLocked().entries

        if !certificateId.isEmpty,
           let hit = entries.first(where: { isAccessible($0, srvLow, accLow) && $0.certificate_ids.contains(certificateId) }) {
            return (hit.key_file, hit.key_id)
        }
        if !applicationId.isEmpty,
           let hit = entries.first(where: { isAccessible($0, srvLow, accLow) && $0.application_id == applicationId }) {
            return (hit.key_file, hit.key_id)
        }
        if !fpLow.isEmpty,
           let hit = entries.first(where: { isAccessible($0, srvLow, accLow) && $0.pubkey_fp.lowercased() == fpLow }) {
            return (hit.key_file, hit.key_id)
        }
        return nil
    }

    /// RENEW 成功后将新证书 ID 追加到原私钥条目的 certificate_ids[]。
    func appendCertId(keyId: String, newCertificateId: String) {
        guard !keyId.isEmpty, !newCertificateId.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        var idx = loadIndexLocked()
        if let i = idx.entries.firstIndex(where: { $0.key_id == keyId }),
           !idx.entries[i].certificate_ids.contains(newCertificateId) {
            idx.entries[i].certificate_ids.append(newCertificateId)
            saveIndexLocked(idx)
        }
    }

    /// 扫码 P10 签发完成后回填真实 application_id。
    func updateApplicationId(keyId: String, newApplicationId: String) {
        guard !keyId.isEmpty, !newApplicationId.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        var idx = loadIndexLocked()
        if let i = idx.entries.firstIndex(where: { $0.key_id == keyId }),
           idx.entries[i].application_id != newApplicationId {
            idx.entries[i].application_id = newApplicationId
            saveIndexLocked(idx)
        }
    }

    /// REKEY 勾选擦除旧签名私钥时，安全擦除加密文件并移除对应账本条目。
    func removeAndWipe(keyId: String, keyFilePath: String) {
        if !keyFilePath.isEmpty {
            settingsStore.secureDelete(URL(fileURLWithPath: keyFilePath))
        }
        guard !keyId.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        var idx = loadIndexLocked()
        let before = idx.entries.count
        idx.entries.removeAll { $0.key_id == keyId }
        if idx.entries.count != before {
            saveIndexLocked(idx)
        }
    }

    /// 对服务端 /certificates 响应字典注入 local_key_status 与 local_key_source 并置顶本机证书。
    func enrichCertsResponse(
        _ rawResp: [String: Any],
        serverAuth: String,
        accountLogin: String,
        localDeviceId: String
    ) -> [String: Any] {
        var result = rawResp
        let hasOuterData = result["data"] is [String: Any]
        var inner = (result["data"] as? [String: Any]) ?? result
        guard let items = inner["items"] as? [[String: Any]] else { return rawResp }

        let srvLow = serverAuth.lowercased()
        let accLow = accountLogin.lowercased()

        lock.lock()
        defer { lock.unlock() }
        var idx = loadIndexLocked()
        var dirty = false
        var localList: [[String: Any]] = []
        var otherList: [[String: Any]] = []

        for var obj in items {
            let cid = (obj["certificate_id"] as? String) ?? ""
            let aid = (obj["application_id"] as? String) ?? ""
            let fpLow = ((obj["pubkey_fingerprint"] as? String) ?? "").lowercased()
            let devId = (obj["client_device_id"] as? String) ?? ""

            var matchIdx: Int?
            if !cid.isEmpty {
                matchIdx = idx.entries.firstIndex { isAccessible($0, srvLow, accLow) && $0.certificate_ids.contains(cid) }
            }
            if matchIdx == nil, !aid.isEmpty {
                if let i = idx.entries.firstIndex(where: { isAccessible($0, srvLow, accLow) && $0.application_id == aid }) {
                    matchIdx = i
                    if !cid.isEmpty, !idx.entries[i].certificate_ids.contains(cid) {
                        idx.entries[i].certificate_ids.append(cid)
                        dirty = true
                    }
                    if idx.entries[i].account_login.isEmpty &&
                        (idx.entries[i].source == "SCAN_P10" || idx.entries[i].source == "VOUCHER") &&
                        !fpLow.isEmpty && idx.entries[i].pubkey_fp.lowercased() == fpLow {
                        idx.entries[i].account_login = accLow
                        dirty = true
                    }
                }
            }
            if matchIdx == nil, !fpLow.isEmpty {
                matchIdx = idx.entries.firstIndex { isAccessible($0, srvLow, accLow) && $0.pubkey_fp.lowercased() == fpLow }
            }

            if let mi = matchIdx {
                obj["local_key_status"] = "LOCAL_MATCHED"
                obj["local_key_source"] = idx.entries[mi].source
                localList.append(obj)
            } else if !localDeviceId.isEmpty && devId == localDeviceId {
                obj["local_key_status"] = "LOCAL_KEY_MISSING"
                obj["local_key_source"] = ""
                otherList.append(obj)
            } else {
                obj["local_key_status"] = "OTHER_DEVICE"
                obj["local_key_source"] = ""
                otherList.append(obj)
            }
        }
        if dirty { saveIndexLocked(idx) }

        inner["items"] = localList + otherList
        if hasOuterData { result["data"] = inner } else { result = inner }
        return result
    }

    private func isAccessible(_ e: KeyVaultEntry, _ srvLow: String, _ accLow: String) -> Bool {
        // 仅按登录账号绑定匹配，不再强绑定可变动的服务器 host:port
        if !FileManager.default.fileExists(atPath: e.key_file) { return false }
        let ea = e.account_login.lowercased()
        if !ea.isEmpty { return ea == accLow }
        return e.source == "SCAN_P10" || e.source == "VOUCHER"
    }

    private func loadIndexLocked() -> KeyVaultIndex {
        guard let data = try? Data(contentsOf: indexURL),
              let idx = try? JSONDecoder().decode(KeyVaultIndex.self, from: data) else {
            return KeyVaultIndex()
        }
        return idx
    }

    private func saveIndexLocked(_ idx: KeyVaultIndex) {
        guard let data = try? JSONEncoder().encode(idx) else { return }
        var url = indexURL
        try? data.write(to: url, options: [.atomic, .completeFileProtection])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }
}

