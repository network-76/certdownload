// 中文模块说明：iOS 非敏感应用配置持久化、Keychain 凭据保护、AES-GCM 私钥归档加密与脱敏操作日志
import CryptoKit
import Foundation
import Security

struct AppSettings {
    var serverHost: String
    var serverPort: Int
    var serverUrl: String
    var outDir: String
    var insecureSkipVerify: Bool
    var caFpSha256: String
    var caDownloadUrl: String = ""
    var autoLogin: Bool
    var savedLoginName: String
    var clientDeviceId: String = ""
    var clientDeviceName: String = ""
}

struct AuditLogItem {
    let time: String
    let level: String
    let title: String
    let detail: String
}

/// 持久化管理：绝不保存明文目录密码或 Bearer 令牌；自动登录口令与归档密钥由 iOS Keychain 保护。
final class AppSettingsStore {

    private let defaults = UserDefaults.standard
    private let keychainService = "com.cis.certapp.secrets"
    private let pwdAccount = "auto_login_password"
    private let aesKeyAccount = "archive_aes256_key"
    private let lock = NSLock()
    private var logs: [AuditLogItem] = []

    let defaultOutDir: String

    init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        var outURL = docs.appendingPathComponent("cis_out", isDirectory: true)
        try? FileManager.default.createDirectory(at: outURL, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? outURL.setResourceValues(values)
        defaultOutDir = outURL.path
    }

    func load() -> AppSettings {
        lock.lock()
        defer { lock.unlock() }
        let host = defaults.string(forKey: "server_host") ?? ""
        let rawPort = defaults.integer(forKey: "server_port")
        let port = (1...65535).contains(rawPort) ? rawPort : 443
        let url = defaults.string(forKey: "server_url") ?? ""
        let savedOut = defaults.string(forKey: "out_dir") ?? ""
        var outDir = savedOut.isEmpty ? defaultOutDir : savedOut
        if (try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)) == nil {
            // iOS 重装或更新后沙盒容器 UUID 可能变化，回退到当前容器默认目录。
            outDir = defaultOutDir
            defaults.set(outDir, forKey: "out_dir")
            try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
        }
        var devId = defaults.string(forKey: "client_device_id") ?? ""
        var devName = KeyVaultStore.normalizeDeviceName(defaults.string(forKey: "client_device_name"))
        if devId.isEmpty {
            devId = KeyVaultStore.generateUuidV4()
            defaults.set(devId, forKey: "client_device_id")
        }
        if devName.isEmpty {
            devName = KeyVaultStore.defaultDeviceName()
            defaults.set(devName, forKey: "client_device_name")
        }
        return AppSettings(
            serverHost: host,
            serverPort: port,
            serverUrl: url,
            outDir: outDir,
            insecureSkipVerify: defaults.bool(forKey: "insecure"),
            caFpSha256: defaults.string(forKey: "ca_fp_sha256") ?? "",
            caDownloadUrl: defaults.string(forKey: "ca_download_url") ?? "",
            autoLogin: defaults.bool(forKey: "auto_login"),
            savedLoginName: defaults.string(forKey: "saved_login_name") ?? "",
            clientDeviceId: devId,
            clientDeviceName: devName
        )
    }

    func save(_ s: AppSettings) {
        lock.lock()
        defer { lock.unlock() }
        defaults.set(s.serverHost, forKey: "server_host")
        defaults.set(s.serverPort, forKey: "server_port")
        defaults.set(s.serverUrl, forKey: "server_url")
        defaults.set(s.outDir, forKey: "out_dir")
        defaults.set(s.insecureSkipVerify, forKey: "insecure")
        defaults.set(s.caFpSha256, forKey: "ca_fp_sha256")
        defaults.set(s.caDownloadUrl, forKey: "ca_download_url")
        defaults.set(s.autoLogin, forKey: "auto_login")
        defaults.set(s.savedLoginName, forKey: "saved_login_name")
        defaults.set(s.clientDeviceId, forKey: "client_device_id")
        defaults.set(s.clientDeviceName, forKey: "client_device_name")
    }

    /// 使用 Keychain 保护的 256 位密钥通过 AES-GCM 加密敏感载荷（本地私钥归档）。
    func encryptBytes(_ plain: Data) -> Data? {
        guard !plain.isEmpty, let key = getOrCreateAesKey() else { return nil }
        return try? AES.GCM.seal(plain, using: key).combined
    }

    /// 解密 AES-GCM 归档私钥。
    func decryptBytes(_ combined: Data) -> Data? {
        guard combined.count > 12, let key = getOrCreateAesKey(),
              let box = try? AES.GCM.SealedBox(combined: combined) else { return nil }
        return try? AES.GCM.open(box, using: key)
    }

    /// 对文件执行零填充覆写后再删除（目录递归处理）。
    func secureDelete(_ url: URL) {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return }
        if isDir.boolValue {
            if let items = try? fm.contentsOfDirectory(at: url, includingPropertiesForKeys: nil) {
                items.forEach { secureDelete($0) }
            }
            try? fm.removeItem(at: url)
            return
        }
        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? UInt64, size > 0,
           let handle = try? FileHandle(forWritingTo: url) {
            let zeros = Data(count: 1024)
            var rem = size
            while rem > 0 {
                let chunk = min(rem, UInt64(zeros.count))
                handle.write(chunk == UInt64(zeros.count) ? zeros : Data(count: Int(chunk)))
                rem -= chunk
            }
            try? handle.synchronize()
            try? handle.close()
        }
        try? fm.removeItem(at: url)
    }

    func saveProtectedPassword(_ plainPassword: String) -> Bool {
        guard let data = plainPassword.data(using: .utf8) else { return false }
        return saveKeychainData(data, account: pwdAccount)
    }

    func loadProtectedPassword() -> String {
        guard let data = loadKeychainData(account: pwdAccount),
              let s = String(data: data, encoding: .utf8) else { return "" }
        return s
    }

    func hasProtectedPassword() -> Bool {
        return loadKeychainData(account: pwdAccount) != nil
    }

    func clearProtectedPassword() {
        deleteKeychainData(account: pwdAccount)
    }

    func recordKeyMapping(id: String, keyPath: String) {
        guard !id.isEmpty, !keyPath.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        var map = (defaults.dictionary(forKey: "key_map_dict") as? [String: String]) ?? [:]
        map[id] = keyPath
        defaults.set(map, forKey: "key_map_dict")
    }

    func lookupKeyMapping(id: String) -> String {
        guard !id.isEmpty else { return "" }
        lock.lock()
        let path = ((defaults.dictionary(forKey: "key_map_dict") as? [String: String]) ?? [:])[id] ?? ""
        lock.unlock()
        return (!path.isEmpty && FileManager.default.fileExists(atPath: path)) ? path : ""
    }

    func appendLog(level: String, title: String, detail: String) {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.dateFormat = "HH:mm:ss"
        let item = AuditLogItem(time: fmt.string(from: Date()), level: level, title: title, detail: detail)
        lock.lock()
        logs.insert(item, at: 0)
        if logs.count > 150 { logs.removeLast(logs.count - 150) }
        lock.unlock()
    }

    func exportLogsArray() -> [[String: String]] {
        lock.lock()
        defer { lock.unlock() }
        return logs.map {
            ["time": $0.time, "level": $0.level, "title": $0.title, "detail": $0.detail]
        }
    }

    func clearLogs() {
        lock.lock()
        logs.removeAll()
        lock.unlock()
    }

    private func getOrCreateAesKey() -> SymmetricKey? {
        if let raw = loadKeychainData(account: aesKeyAccount), raw.count == 32 {
            return SymmetricKey(data: raw)
        }
        let key = SymmetricKey(size: .bits256)
        let raw = key.withUnsafeBytes { Data($0) }
        guard saveKeychainData(raw, account: aesKeyAccount) else { return nil }
        return key
    }

    private func saveKeychainData(_ data: Data, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    private func loadKeychainData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    private func deleteKeychainData(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}

