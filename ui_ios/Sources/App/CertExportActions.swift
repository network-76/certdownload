// 中文模块说明：封装 iOS 端「导出P12包」与「导出PEM」业务编排，与 Android 版逻辑严格对齐
import Foundation

final class CertExportActions {

    private let settingsStore: AppSettingsStore
    private let nativeClient: NativeCisClient
    private let exportHelper: CertExportHelper
    private let keyVaultStore: KeyVaultStore?

    private static let uuidRegex = try! NSRegularExpression(
        pattern: "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )

    init(settingsStore: AppSettingsStore, nativeClient: NativeCisClient, exportHelper: CertExportHelper, keyVaultStore: KeyVaultStore? = nil) {
        self.settingsStore = settingsStore
        self.nativeClient = nativeClient
        self.exportHelper = exportHelper
        self.keyVaultStore = keyVaultStore
    }

    static func isValidArchiveId(_ idKey: String) -> Bool {
        let range = NSRange(location: 0, length: idKey.utf16.count)
        return uuidRegex.firstMatch(in: idKey, options: [], range: range) != nil
    }

    /// 使用 Keychain AES-GCM 加密归档私钥至 keys/<uuid>.der.enc，并零填充擦除明文源文件。
    static func archivePrivateKey(settingsStore: AppSettingsStore, outDir: String, idKey: String, srcKeyURL: URL) -> String {
        guard isValidArchiveId(idKey), FileManager.default.fileExists(atPath: srcKeyURL.path) else {
            return ""
        }
        let keysDir = URL(fileURLWithPath: outDir).appendingPathComponent("keys", isDirectory: true)
        try? FileManager.default.createDirectory(at: keysDir, withIntermediateDirectories: true)
        let dst = keysDir.appendingPathComponent("\(idKey).der.enc")
        guard var plain = try? Data(contentsOf: srcKeyURL),
              let enc = settingsStore.encryptBytes(plain) else {
            return ""
        }
        plain.resetBytes(in: 0..<plain.count)
        do {
            try enc.write(to: dst, options: [.atomic, .completeFileProtection])
            settingsStore.secureDelete(srcKeyURL)
            return dst.path
        } catch {
            return ""
        }
    }

    func resolveArchivedKey(outDir: String, appId: String, certId: String, manualPath: String) -> String {
        let fm = FileManager.default
        let m = manualPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !m.isEmpty, fm.fileExists(atPath: m) { return m }

        var candidates: [String] = []
        if Self.isValidArchiveId(appId) {
            let mapped = settingsStore.lookupKeyMapping(id: appId)
            if !mapped.isEmpty { candidates.append(mapped) }
            candidates.append("\(outDir)/keys/\(appId).der.enc")
            candidates.append("\(outDir)/keys/\(appId).der")
        }
        if Self.isValidArchiveId(certId) {
            let mapped = settingsStore.lookupKeyMapping(id: certId)
            if !mapped.isEmpty { candidates.append(mapped) }
            candidates.append("\(outDir)/keys/\(certId).der.enc")
            candidates.append("\(outDir)/keys/\(certId).der")
        }
        return candidates.first { !$0.isEmpty && fm.fileExists(atPath: $0) } ?? ""
    }

    func withMaterializedKey<T>(keyPath: String, workDir: URL, block: (String) -> T) -> T {
        if keyPath.isEmpty || !keyPath.hasSuffix(".enc") {
            return block(keyPath)
        }
        guard let encData = try? Data(contentsOf: URL(fileURLWithPath: keyPath)),
              var plain = settingsStore.decryptBytes(encData) else {
            return block("")
        }
        let tmpKey = workDir.appendingPathComponent("tmp_key_\(DispatchTime.now().uptimeNanoseconds).der")
        defer {
            plain.resetBytes(in: 0..<plain.count)
            settingsStore.secureDelete(tmpKey)
        }
        do {
            try plain.write(to: tmpKey, options: [.atomic, .completeFileProtection])
            plain.resetBytes(in: 0..<plain.count)
            return block(tmpKey.path)
        } catch {
            return block("")
        }
    }

    func handleExportP12(
        req: [String: Any],
        settings s: AppSettings,
        allowHost: String,
        bearerToken: String,
        authorizedExportDir: URL?,
        accountLogin: String = ""
    ) -> (Bool, [String: Any], String) {
        let appId = (req["application_id"] as? String) ?? ""
        let certId = (req["certificate_id"] as? String) ?? ""
        let tplCode = (req["template_code"] as? String) ?? ""
        let rawProfile = (req["p12_profile"] as? String) ?? ""
        let profile = rawProfile.isEmpty ? "GM" : rawProfile
        let pass = (req["p12_passphrase"] as? String) ?? ""
        let includeCa = (req["include_ca"] as? Bool) ?? false
        let isWapi1 = isWapi1TemplateCode(tplCode)

        if appId.isEmpty { return (false, [:], "缺少申请编号 application_id") }
        if pass.isEmpty { return (false, [:], "请输入 P12 打包口令") }

        let manualKey = ((req["key_path"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let srvAuth = KeyVaultStore.serverAuthority(s.serverUrl)
        let keyPath = !manualKey.isEmpty ? manualKey
            : (keyVaultStore?.resolveKey(serverAuth: srvAuth, accountLogin: accountLogin, applicationId: appId, certificateId: certId, pubkeyFp: "")?.0
                ?? resolveArchivedKey(outDir: s.outDir, appId: appId, certId: certId, manualPath: ""))
        if keyPath.isEmpty {
            return (false, [:], "未找到该证书对应的本机私钥（可能未归档或在其他设备签发），请重新申领或手动选择私钥文件")
        }

        let tmpDir = URL(fileURLWithPath: s.outDir).appendingPathComponent("export_tmp_\(Int(Date().timeIntervalSince1970 * 1000))", isDirectory: true)
        try? FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { settingsStore.secureDelete(tmpDir) }

        return withMaterializedKey(keyPath: keyPath, workDir: tmpDir) { effectiveKey in
            if effectiveKey.isEmpty {
                return (false, [:], "解密本机归档私钥失败")
            }
            let bundleMode = (!isWapi1 && includeCa) ? "FULL" : "USER_AS"
            let dl = nativeClient.downloadBundle(
                baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                token: bearerToken, applicationId: appId, ticket: "",
                bundleMode: bundleMode, keyPath: effectiveKey, outDir: tmpDir.path
            )
            guard (dl["ok"] as? Bool) == true else {
                let err = (dl["error"] as? String) ?? "拉取证书包失败"
                settingsStore.appendLog(level: "ERR", title: "export-p12", detail: err)
                return (false, [:], err)
            }

            let userCert = tmpDir.appendingPathComponent("user_cert.cer")
            guard FileManager.default.fileExists(atPath: userCert.path) else {
                return (false, [:], "证书包中缺少用户证书 user_cert.cer")
            }
            let extraCerts = collectExtraCertPaths(dir: tmpDir, isWapi1: isWapi1, includeCa: !isWapi1 && includeCa)
            let prefix = isWapi1 ? "wapi1" : "wapi2"
            let outName = "\(prefix)_\(profile.lowercased())_\(exportHelper.makeTimestampTag()).p12"
            let tmpP12 = tmpDir.appendingPathComponent(outName)

            let pack = nativeClient.exportP12(
                profile: profile,
                privKeyPath: effectiveKey,
                userCertPath: userCert.path,
                extraCertPaths: extraCerts,
                passphrase: pass,
                friendlyName: tplCode.isEmpty ? prefix : tplCode,
                outP12Path: tmpP12.path
            )
            guard (pack["ok"] as? Bool) == true else {
                let err = (pack["error"] as? String) ?? "打包 P12 失败"
                settingsStore.appendLog(level: "ERR", title: "export-p12", detail: err)
                return (false, [:], err)
            }

            let wr = exportHelper.exportFiles([(outName, tmpP12)], targetDirURL: authorizedExportDir)
            guard wr.ok else {
                settingsStore.appendLog(level: "ERR", title: "export-p12", detail: wr.error)
                return (false, [:], wr.error)
            }
            settingsStore.appendLog(level: "OK", title: "export-p12", detail: "\(profile) -> \(wr.locationDesc)\(outName)")
            return (true, [
                "location": wr.locationDesc,
                "files": wr.writtenFiles,
                "p12_profile": profile,
                "extra_cert_count": extraCerts.count
            ], "")
        }
    }

    func handleExportPem(
        req: [String: Any],
        settings s: AppSettings,
        allowHost: String,
        bearerToken: String,
        authorizedExportDir: URL?,
        accountLogin: String = ""
    ) -> (Bool, [String: Any], String) {
        let appId = (req["application_id"] as? String) ?? ""
        let certId = (req["certificate_id"] as? String) ?? ""
        let tplCode = (req["template_code"] as? String) ?? ""
        let includeCa = (req["include_ca"] as? Bool) ?? false
        let isWapi1 = isWapi1TemplateCode(tplCode)

        if appId.isEmpty { return (false, [:], "缺少申请编号 application_id") }

        let manualKey = ((req["key_path"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let srvAuth = KeyVaultStore.serverAuthority(s.serverUrl)
        let effectiveKeyPath = !manualKey.isEmpty ? manualKey
            : (keyVaultStore?.resolveKey(serverAuth: srvAuth, accountLogin: accountLogin, applicationId: appId, certificateId: certId, pubkeyFp: "")?.0
                ?? resolveArchivedKey(outDir: s.outDir, appId: appId, certId: certId, manualPath: ""))

        let tmpDir = URL(fileURLWithPath: s.outDir).appendingPathComponent("export_pem_\(Int(Date().timeIntervalSince1970 * 1000))", isDirectory: true)
        try? FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { settingsStore.secureDelete(tmpDir) }

        return withMaterializedKey(keyPath: effectiveKeyPath, workDir: tmpDir) { plainKey in
            let bundleMode = (!isWapi1 && includeCa) ? "FULL" : "USER_AS"
            let dl = nativeClient.downloadBundle(
                baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                token: bearerToken, applicationId: appId, ticket: "",
                bundleMode: bundleMode, keyPath: plainKey, outDir: tmpDir.path
            )
            guard (dl["ok"] as? Bool) == true else {
                let err = (dl["error"] as? String) ?? "拉取证书包失败"
                settingsStore.appendLog(level: "ERR", title: "export-pem", detail: err)
                return (false, [:], err)
            }

            let tag = exportHelper.makeTimestampTag()
            let prefix = isWapi1 ? "wapi1" : "wapi2"
            var pairs: [(String, URL)] = []
            let userCert = tmpDir.appendingPathComponent("user_cert.cer")
            if FileManager.default.fileExists(atPath: userCert.path) {
                pairs.append(("\(prefix)_\(tag)_user_cert.cer", userCert))
            }
            for extraPath in collectExtraCertPaths(dir: tmpDir, isWapi1: isWapi1, includeCa: !isWapi1 && includeCa) {
                let ef = URL(fileURLWithPath: extraPath)
                if FileManager.default.fileExists(atPath: ef.path) {
                    pairs.append(("\(prefix)_\(tag)_\(ef.lastPathComponent)", ef))
                }
            }

            let wr = exportHelper.exportFiles(pairs, targetDirURL: authorizedExportDir)
            guard wr.ok else {
                settingsStore.appendLog(level: "ERR", title: "export-pem", detail: wr.error)
                return (false, [:], wr.error)
            }
            settingsStore.appendLog(level: "OK", title: "export-pem", detail: "\(wr.writtenFiles.count) 个文件 -> \(wr.locationDesc)")
            return (true, [
                "location": wr.locationDesc,
                "files": wr.writtenFiles,
                "include_ca": !isWapi1 && includeCa
            ], "")
        }
    }

    private func collectExtraCertPaths(dir: URL, isWapi1: Bool, includeCa: Bool) -> [String] {
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.isRegularFileKey]
        ) else { return [] }
        return items.sorted { $0.lastPathComponent < $1.lastPathComponent }.compactMap { url in
            let name = url.lastPathComponent
            guard name.lowercased().hasSuffix(".cer"), name != "user_cert.cer" else { return nil }
            if isWapi1 {
                return name.hasPrefix("as_cert") ? url.path : nil
            }
            let isAs = name.hasPrefix("as_sign_") || name.hasPrefix("as_enc_")
            let isCa = name.hasPrefix("ca_int_") || name.hasPrefix("ca_root_")
            return (isAs || (includeCa && isCa)) ? url.path : nil
        }
    }
}

