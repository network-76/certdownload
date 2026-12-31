// 中文模块说明：WKWebView JS Bridge 命令路由器，完整覆盖 Windows/Android 版全部 action
import Foundation

protocol HostUiDelegate: AnyObject {
    func sendReplyToWeb(_ replyJson: String)
    func launchFilePicker(kind: String, completion: @escaping (Bool, String, String) -> Void)
    func launchDirPicker(completion: @escaping (Bool, URL?, String, String) -> Void)
    func launchQrScanner(completion: @escaping (Bool, String, String) -> Void)
    func showOutputDirSummary(_ dirPath: String)
}

final class WebBridge {

    let settingsStore: AppSettingsStore
    let keyVaultStore: KeyVaultStore
    let httpManager: HttpClientManager
    let nativeClient: NativeCisClient
    let exportActions: CertExportActions
    weak var uiDelegate: HostUiDelegate?

    private let queue = DispatchQueue(label: "com.cis.certapp.bridge", qos: .userInitiated)
    private let stateLock = NSLock()

    var bearerToken: String = ""
    var loginName: String = ""
    private var pickedKeyPaths = Set<String>()
    private var pickedCaPaths = Set<String>()
    private var pickedExportDirs: [String: URL] = [:]

    init(
        settingsStore: AppSettingsStore,
        httpManager: HttpClientManager,
        nativeClient: NativeCisClient,
        exportHelper: CertExportHelper,
        uiDelegate: HostUiDelegate
    ) {
        self.settingsStore = settingsStore
        self.keyVaultStore = KeyVaultStore(settingsStore: settingsStore)
        self.httpManager = httpManager
        self.nativeClient = nativeClient
        self.exportActions = CertExportActions(settingsStore: settingsStore, nativeClient: nativeClient, exportHelper: exportHelper, keyVaultStore: self.keyVaultStore)
        self.uiDelegate = uiDelegate

        let backend = nativeClient.backendName()
        settingsStore.appendLog(level: "OK", title: "app.init", detail: "iOS 证书助手已启动（密码后端 \(backend)）")
    }

    func clearSessionState() {
        stateLock.lock()
        bearerToken = ""
        loginName = ""
        pickedKeyPaths.removeAll()
        pickedCaPaths.removeAll()
        pickedExportDirs.removeAll()
        stateLock.unlock()
    }

    func destroy() {
        clearSessionState()
    }

    func currentToken() -> String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return bearerToken
    }

    func setSession(token: String, user: String) {
        stateLock.lock()
        if !loginName.isEmpty && loginName.caseInsensitiveCompare(user) != .orderedSame {
            pickedKeyPaths.removeAll()
        }
        bearerToken = token
        loginName = user
        stateLock.unlock()
    }

    func currentLoginName() -> String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return loginName
    }

    func isPickedKey(_ path: String) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return pickedKeyPaths.contains(path)
    }

    func isPickedCa(_ path: String) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return pickedCaPaths.contains(path)
    }

    func exportDirURL(for key: String) -> URL? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return pickedExportDirs[key]
    }

    func handleMessage(_ req: [String: Any]) {
        let reqId = (req["req_id"] as? String) ?? ""
        let action = (req["action"] as? String) ?? ""

        switch action {
        case "os.pick_dir":
            let curDir = settingsStore.load().outDir
            uiDelegate?.sendReplyToWeb(makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: ["path": curDir], errMsg: ""))
            return
        case "os.pick_file":
            let kind = (req["kind"] as? String) ?? "key"
            uiDelegate?.launchFilePicker(kind: kind) { [weak self] ok, path, err in
                guard let self = self else { return }
                if ok, !path.isEmpty {
                    self.stateLock.lock()
                    if kind == "ca" { self.pickedCaPaths.insert(path) } else { self.pickedKeyPaths.insert(path) }
                    self.stateLock.unlock()
                }
                self.uiDelegate?.sendReplyToWeb(self.makeReply(reqId: reqId, ok: ok, code: 0, httpStatus: 0, data: ["path": path], errMsg: err))
            }
            return
        case "os.pick_export_dir":
            uiDelegate?.launchDirPicker { [weak self] ok, dirURL, desc, err in
                guard let self = self else { return }
                let uriKey = dirURL?.path ?? ""
                if ok, let u = dirURL, !uriKey.isEmpty {
                    self.stateLock.lock()
                    self.pickedExportDirs[uriKey] = u
                    self.stateLock.unlock()
                }
                self.uiDelegate?.sendReplyToWeb(
                    self.makeReply(reqId: reqId, ok: ok, code: 0, httpStatus: 0, data: ["tree_uri": uriKey, "desc": desc], errMsg: err)
                )
            }
            return
        case "os.open_dir":
            let baseDir = URL(fileURLWithPath: settingsStore.load().outDir).standardizedFileURL
            let rawPath = (req["path"] as? String) ?? ""
            let reqURL = URL(fileURLWithPath: rawPath.isEmpty ? baseDir.path : rawPath).standardizedFileURL
            let allowed = reqURL.path == baseDir.path || reqURL.path.hasPrefix(baseDir.path + "/")
            if !allowed {
                uiDelegate?.sendReplyToWeb(makeReply(reqId: reqId, ok: false, code: -2, httpStatus: 0, data: [:], errMsg: "目标目录不在受控输出目录内"))
                return
            }
            uiDelegate?.showOutputDirSummary(reqURL.path)
            uiDelegate?.sendReplyToWeb(makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: [:], errMsg: ""))
            return
        case "os.scan_qr":
            uiDelegate?.launchQrScanner { [weak self] ok, text, err in
                guard let self = self else { return }
                self.uiDelegate?.sendReplyToWeb(self.makeReply(reqId: reqId, ok: ok, code: 0, httpStatus: 0, data: ["text": text], errMsg: err))
            }
            return
        default:
            break
        }

        queue.async { [weak self] in
            guard let self = self else { return }
            let reply = self.dispatchBackground(reqId: reqId, action: action, req: req)
            self.uiDelegate?.sendReplyToWeb(reply)
        }
    }

    private func dispatchBackground(reqId: String, action: String, req: [String: Any]) -> String {
        switch action {
        case "app.init":
            return handleInit(reqId: reqId)
        case "settings.save":
            return handleSaveSettings(reqId: reqId, req: req)
        case "logs.list":
            return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: ["items": settingsStore.exportLogsArray()], errMsg: "")
        case "logs.clear":
            settingsStore.clearLogs()
            return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: [:], errMsg: "")
        case "auth.logout":
            clearSessionState()
            settingsStore.appendLog(level: "OK", title: "auth.logout", detail: "已退出登录并清除会话令牌")
            return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: [:], errMsg: "")
        case "ca.download", "ca.import_file":
            return handleCaInspect(reqId: reqId, action: action, req: req)
        case "ca.install_system":
            return handleCaTrustCommit(reqId: reqId)
        case "ca.check_trust":
            let fp = settingsStore.load().caFpSha256
            let trusted = httpManager.isCaTrusted(expectedFp: fp)
            return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: ["trusted": trusted, "sha256": fp], errMsg: "")
        default:
            break
        }

        let s = settingsStore.load()
        guard let parsed = parseHttpsHostPort(s.serverUrl) else {
            return makeReply(reqId: reqId, ok: false, code: -2, httpStatus: 0, data: [:], errMsg: "尚未配置有效的 HTTPS 服务器地址，请先前往设置页填写")
        }
        return dispatchServerAction(reqId: reqId, action: action, req: req, settings: s, allowHost: parsed.0, cfgAuthority: parsed.1)
    }

    private func handleInit(reqId: String) -> String {
        let s = settingsStore.load()
        let trusted = httpManager.isCaTrusted(expectedFp: s.caFpSha256)
        let curUser = currentLoginName()
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: [
            "server_host": s.serverHost,
            "server_port": s.serverPort,
            "server_url": s.serverUrl,
            "out_dir": s.outDir,
            "insecure": s.insecureSkipVerify,
            "ca_trusted": trusted,
            "ca_fp": s.caFpSha256,
            "ca_download_url": s.caDownloadUrl,
            "auto_login": s.autoLogin,
            "saved_login_name": s.savedLoginName,
            "has_saved_password": settingsStore.hasProtectedPassword(),
            "logged_in": !currentToken().isEmpty,
            "login_name": curUser.isEmpty ? s.savedLoginName : curUser,
            "client_device_id": s.clientDeviceId,
            "client_device_name": s.clientDeviceName,
            "client_platform": "IOS"
        ], errMsg: "")
    }

    private func handleSaveSettings(reqId: String, req: [String: Any]) -> String {
        let cur = settingsStore.load()
        var host = ((req["server_host"] as? String) ?? cur.serverHost).trimmingCharacters(in: .whitespacesAndNewlines)
        while host.hasSuffix("/") { host.removeLast() }
        if host.lowercased().hasPrefix("https://") { host = String(host.dropFirst(8)) }
        else if host.lowercased().hasPrefix("http://") { host = String(host.dropFirst(7)) }

        let port = (req["server_port"] as? Int) ?? cur.serverPort
        if !host.isEmpty {
            if !(1...65535).contains(port) {
                return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "端口号需在 1 ~ 65535 范围内")
            }
            if host.contains("/") || host.contains(" ") || host.contains("@") || host.contains("\\") || host.contains("#") {
                return makeReply(reqId: reqId, ok: false, code: -2, httpStatus: 0, data: [:], errMsg: "服务器 IP / 域名格式无效")
            }
        }
        let validPort = (1...65535).contains(port) ? port : 443
        let fullUrl = host.isEmpty ? "" : "https://\(host):\(validPort)"
        let insecure = (req["insecure"] as? Bool) ?? cur.insecureSkipVerify

        let hasAuto = req.keys.contains("auto_login")
        var autoLogin = hasAuto ? ((req["auto_login"] as? Bool) ?? cur.autoLogin) : cur.autoLogin
        var savedUser = cur.savedLoginName
        // 修改服务器 IP/端口时保留已保存密码，仅在用户主动关闭“保存”时清除
        if hasAuto {
            if !autoLogin {
                savedUser = ""
                settingsStore.clearProtectedPassword()
            } else if let u = req["saved_login_name"] as? String, !u.isEmpty {
                savedUser = u
            }
        }

        let devName: String
        if req.keys.contains("client_device_name") {
            let norm = KeyVaultStore.normalizeDeviceName(req["client_device_name"] as? String)
            devName = norm.isEmpty ? KeyVaultStore.defaultDeviceName() : norm
        } else {
            devName = cur.clientDeviceName
        }

        let caDownloadUrl: String
        if req.keys.contains("ca_download_url") {
            caDownloadUrl = ((req["ca_download_url"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            caDownloadUrl = cur.caDownloadUrl
        }

        settingsStore.save(AppSettings(
            serverHost: host,
            serverPort: validPort,
            serverUrl: fullUrl,
            outDir: cur.outDir,
            insecureSkipVerify: insecure,
            caFpSha256: cur.caFpSha256,
            caDownloadUrl: caDownloadUrl,
            autoLogin: autoLogin,
            savedLoginName: savedUser,
            clientDeviceId: cur.clientDeviceId,
            clientDeviceName: devName
        ))
        settingsStore.appendLog(level: "OK", title: "settings.save", detail: "已保存配置 \(fullUrl.isEmpty ? "(空)" : fullUrl)")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: [
            "server_url": fullUrl,
            "ca_download_url": caDownloadUrl,
            "client_device_name": devName,
            "has_saved_password": settingsStore.hasProtectedPassword()
        ], errMsg: "")
    }

    private func handleCaInspect(reqId: String, action: String, req: [String: Any]) -> String {
        let result: Result<CaCertInfo, Error>
        if action == "ca.download" {
            let s = settingsStore.load()
            result = httpManager.downloadAndInspectCa(serverUrl: s.serverUrl, customUrl: s.caDownloadUrl, bearerToken: currentToken())
        } else {
            let picked = ((req["path"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if picked.isEmpty || !isPickedCa(picked) {
                return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "请通过系统文件选择器选择根 CA 文件")
            }
            result = httpManager.importAndInspectCa(filePath: picked)
        }

        switch result {
        case .failure(let err):
            let msg = err.localizedDescription
            settingsStore.appendLog(level: "ERR", title: action, detail: msg)
            return makeReply(reqId: reqId, ok: false, code: -5, httpStatus: 0, data: [:], errMsg: msg)
        case .success(let info):
            var cur = settingsStore.load()
            cur.caFpSha256 = info.sha256Colon
            settingsStore.save(cur)
            settingsStore.appendLog(level: "OK", title: action, detail: "已解析根 CA 指纹 \(info.sha256Colon.prefix(23))...")
            return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: [
                "subject": info.subject,
                "issuer": info.issuer,
                "not_before": info.notBefore,
                "not_after": info.notAfter,
                "sha256": info.sha256Colon,
                "cer_path": info.cerPath,
                "trusted": info.trusted
            ], errMsg: "")
        }
    }

    private func handleCaTrustCommit(reqId: String) -> String {
        switch httpManager.commitPendingCaTrust() {
        case .failure(let err):
            let msg = err.localizedDescription
            settingsStore.appendLog(level: "ERR", title: "ca.trust", detail: msg)
            return makeReply(reqId: reqId, ok: false, code: -5, httpStatus: 0, data: [:], errMsg: msg)
        case .success(let fp):
            var cur = settingsStore.load()
            cur.caFpSha256 = fp
            settingsStore.save(cur)
            settingsStore.appendLog(level: "OK", title: "ca.trust", detail: "根 CA 已加入 App 私有信任库")
            return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 0, data: ["trusted": true, "sha256": fp], errMsg: "")
        }
    }

    func handleLogin(reqId: String, req: [String: Any], s: AppSettings, allowHost: String) -> String {
        let rawUser = (req["login_name"] as? String) ?? ""
        let user = rawUser.isEmpty ? s.savedLoginName : rawUser
        let remember = (req["remember"] as? Bool) ?? false
        let useSaved = (req["use_saved"] as? Bool) ?? false
        var pass = (req["password"] as? String) ?? ""
        if pass.isEmpty && useSaved { pass = settingsStore.loadProtectedPassword() }
        if user.isEmpty || pass.isEmpty {
            return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "请输入目录账号和密码")
        }

        let authRes = nativeClient.authDirectory(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, loginName: user, password: pass)
        guard (authRes["ok"] as? Bool) == true else {
            let err = (authRes["error"] as? String) ?? "认证失败"
            settingsStore.appendLog(level: "ERR", title: "auth \(user)", detail: err)
            return makeReply(
                reqId: reqId, ok: false,
                code: (authRes["code"] as? Int) ?? -3,
                httpStatus: (authRes["http_status"] as? Int) ?? 0,
                data: [:], errMsg: err
            )
        }
        let d = (authRes["data"] as? [String: Any]) ?? [:]
        let token = (d["token"] as? String) ?? ""
        setSession(token: token, user: user)
        if remember { _ = settingsStore.saveProtectedPassword(pass) } else { settingsStore.clearProtectedPassword() }
        var updated = s
        updated.autoLogin = remember
        updated.savedLoginName = remember ? user : ""
        settingsStore.save(updated)

        let profRes = nativeClient.fetchProfile(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, token: token)
        let profObj: Any = ((profRes["ok"] as? Bool) == true) ? (profRes["data"] ?? NSNull()) : NSNull()
        settingsStore.appendLog(level: "OK", title: "auth \(user)", detail: remember ? "已登录并加密保存自动登录凭据" : "已换取短期 Bearer 令牌")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: [
            "login_name": user,
            "auto_login": remember,
            "has_saved_password": remember,
            "profile": profObj
        ], errMsg: "")
    }

    func forwardRaw(reqId: String, raw: [String: Any]) -> String {
        let ok = (raw["ok"] as? Bool) == true
        let data = (raw["data"] as? [String: Any]) ?? [:]
        return makeReply(
            reqId: reqId, ok: ok,
            code: (raw["code"] as? Int) ?? (ok ? 0 : -1),
            httpStatus: (raw["http_status"] as? Int) ?? 0,
            data: data,
            errMsg: (raw["error"] as? String) ?? ""
        )
    }

    func parseHttpsHostPort(_ urlStr: String) -> (String, String)? {
        let trimmed = urlStr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains("\\"),
              !trimmed.contains("#"),
              !trimmed.unicodeScalars.contains(where: { $0.value <= 0x20 || $0.value == 0x7F }),
              let comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "https",
              comps.user == nil,
              comps.password == nil,
              let host = comps.host, !host.isEmpty else {
            return nil
        }
        let port = comps.port ?? 443
        guard (1...65535).contains(port) else { return nil }
        return (host, "\(host.lowercased()):\(port)")
    }

    func makeReply(reqId: String, ok: Bool, code: Int, httpStatus: Int, data: [String: Any], errMsg: String) -> String {
        let obj: [String: Any] = [
            "req_id": reqId,
            "ok": ok,
            "code": code,
            "http_status": httpStatus,
            "data": data,
            "error_message": errMsg
        ]
        guard let d = try? JSONSerialization.data(withJSONObject: obj),
              let s = String(data: d, encoding: .utf8) else {
            return "{\"req_id\":\"\(reqId)\",\"ok\":false,\"code\":-1,\"http_status\":0,\"data\":{},\"error_message\":\"序列化响应失败\"}"
        }
        return s
    }
}

