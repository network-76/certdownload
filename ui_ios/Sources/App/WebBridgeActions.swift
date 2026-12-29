// 中文模块说明：WebBridge 服务端业务扩展（申领、下载、列表、AS 证书、换证、扫码上传与凭证兑换）
import Foundation

extension WebBridge {

    func dispatchServerAction(
        reqId: String,
        action: String,
        req: [String: Any],
        settings s: AppSettings,
        allowHost: String,
        cfgAuthority: String
    ) -> String {
        let token = currentToken()
        switch action {
        case "auth.login":
            return handleLogin(reqId: reqId, req: req, s: s, allowHost: allowHost)
        case "enroll.profile":
            return forwardRaw(reqId: reqId, raw: nativeClient.fetchProfile(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, token: token))
        case "enroll.submit":
            return handleEnrollSubmit(reqId: reqId, req: req, s: s, allowHost: allowHost, token: token)
        case "certs.list":
            let stRaw = (req["state"] as? String) ?? ""
            let st = stRaw.isEmpty ? "ACTIVE" : stRaw
            let net = (req["network_code"] as? String) ?? ""
            let lim = max(1, (req["limit"] as? Int) ?? 20)
            return forwardRaw(reqId: reqId, raw: nativeClient.listCerts(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, token: token, state: st, networkCode: net, limit: lim))
        case "certs.download_bundle":
            return handleDownloadBundle(reqId: reqId, req: req, s: s, allowHost: allowHost, token: token)
        case "certs.export_p12":
            return handleExportAction(reqId: reqId, req: req, s: s, allowHost: allowHost, token: token, isP12: true)
        case "certs.export_pem":
            return handleExportAction(reqId: reqId, req: req, s: s, allowHost: allowHost, token: token, isP12: false)
        case "certs.fetch_as":
            return handleFetchAs(reqId: reqId, req: req, s: s, allowHost: allowHost, token: token)
        case "certs.renew":
            return handleRenew(reqId: reqId, req: req, s: s, allowHost: allowHost, token: token)
        case "voucher.scan_meta", "voucher.voucher_meta":
            return handleVoucherMeta(reqId: reqId, action: action, req: req, s: s, allowHost: allowHost, cfgAuthority: cfgAuthority)
        case "voucher.scan_p10":
            return handleScanP10(reqId: reqId, req: req, s: s, allowHost: allowHost, cfgAuthority: cfgAuthority)
        case "voucher.poll_scan":
            return handlePollScan(reqId: reqId, req: req, s: s, allowHost: allowHost)
        case "voucher.redeem":
            return handleRedeemVoucher(reqId: reqId, req: req, s: s, allowHost: allowHost, cfgAuthority: cfgAuthority)
        default:
            return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "未知指令: \(action)")
        }
    }

    private func handleExportAction(
        reqId: String, req: [String: Any], s: AppSettings,
        allowHost: String, token: String, isP12: Bool
    ) -> String {
        let manualKey = ((req["key_path"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let treeUri = ((req["export_tree_uri"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualKey.isEmpty && !isPickedKey(manualKey) {
            return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "请通过系统文件选择器选择本地私钥")
        }
        var dirURL: URL?
        if !treeUri.isEmpty {
            guard let u = exportDirURL(for: treeUri) else {
                return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "导出目录必须通过系统目录选择器授权")
            }
            dirURL = u
        }
        let res = isP12
            ? exportActions.handleExportP12(req: req, settings: s, allowHost: allowHost, bearerToken: token, authorizedExportDir: dirURL)
            : exportActions.handleExportPem(req: req, settings: s, allowHost: allowHost, bearerToken: token, authorizedExportDir: dirURL)
        return makeReply(reqId: reqId, ok: res.0, code: res.0 ? 0 : -3, httpStatus: 0, data: res.1, errMsg: res.2)
    }

    private func handleEnrollSubmit(reqId: String, req: [String: Any], s: AppSettings, allowHost: String, token: String) -> String {
        let tplRaw = (req["template_code"] as? String) ?? ""
        let tpl = tplRaw.isEmpty ? "wapi-2.0" : tplRaw
        let roleRaw = (req["protocol_role"] as? String) ?? ""
        let role = roleRaw.isEmpty ? "REQ" : roleRaw
        let ctypeRaw = (req["certificate_type"] as? String) ?? ""
        let ctype = ctypeRaw.isEmpty ? "PERSONAL" : ctypeRaw
        let dev = (req["device_uuid"] as? String) ?? ""
        let net = (req["network_code"] as? String) ?? ""
        let bmodeRaw = (req["bundle_mode"] as? String) ?? ""
        let bmode = bmodeRaw.isEmpty ? "USER_AS" : bmodeRaw
        let reqSn = (req["request_sn"] as? String) ?? ""
        let alg = (req["algorithm_suite"] as? String) ?? ""
        let days = max(1, (req["validity_days"] as? Int) ?? 365)
        let isWapi1 = isWapi1TemplateCode("\(alg) \(tpl)")
        try? FileManager.default.createDirectory(atPath: s.outDir, withIntermediateDirectories: true)

        let res = nativeClient.enroll(
            baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, token: token,
            templateCode: tpl, protocolRole: role, certType: ctype, deviceUuid: dev,
            networkCode: net, validityDays: days, idempotencyKey: reqSn, isWapi1: isWapi1, outDir: s.outDir
        )
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "申领失败"
            settingsStore.appendLog(level: "ERR", title: "enroll \(tpl)", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        let d = (res["data"] as? [String: Any]) ?? [:]
        let appId = (d["application_id"] as? String) ?? ""
        let state = (d["state"] as? String) ?? ""
        let fp = (d["pubkey_fp"] as? String) ?? ""
        let srcKeyURL = URL(fileURLWithPath: s.outDir).appendingPathComponent("client_key.der")
        let keyPath = CertExportActions.archivePrivateKey(settingsStore: settingsStore, outDir: s.outDir, idKey: appId, srcKeyURL: srcKeyURL)
        if !keyPath.isEmpty { settingsStore.recordKeyMapping(id: appId, keyPath: keyPath) }

        var downloaded = false
        if state == "ISSUED" && !appId.isEmpty {
            let dl = exportActions.withMaterializedKey(keyPath: keyPath, workDir: URL(fileURLWithPath: s.outDir)) { plainKey in
                nativeClient.downloadBundle(
                    baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                    token: token, applicationId: appId, ticket: "", bundleMode: bmode,
                    keyPath: plainKey, outDir: s.outDir
                )
            }
            guard (dl["ok"] as? Bool) == true else {
                let err = (dl["error"] as? String) ?? "下载证书包失败"
                settingsStore.appendLog(level: "ERR", title: "download-bundle", detail: err)
                return makeReply(reqId: reqId, ok: false, code: (dl["code"] as? Int) ?? -3, httpStatus: (dl["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
            }
            downloaded = true
        }
        settingsStore.appendLog(level: "OK", title: "enroll \(tpl)", detail: "state=\(state) fp=\(fp)")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: [
            "application_id": appId,
            "state": state,
            "reason_code": (d["reason_code"] as? String) ?? "",
            "pubkey_fp": fp,
            "bundle_mode": bmode,
            "downloaded": downloaded,
            "out_dir": s.outDir
        ], errMsg: "")
    }

    private func handleDownloadBundle(reqId: String, req: [String: Any], s: AppSettings, allowHost: String, token: String) -> String {
        let appId = (req["application_id"] as? String) ?? ""
        let ticket = (req["ticket"] as? String) ?? ""
        let bmodeRaw = (req["bundle_mode"] as? String) ?? ""
        let bmode = bmodeRaw.isEmpty ? "USER_AS" : bmodeRaw
        let manualKey = ((req["key_path"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualKey.isEmpty && !isPickedKey(manualKey) {
            return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "请通过系统文件选择器选择本地私钥")
        }
        let keyPath = exportActions.resolveArchivedKey(outDir: s.outDir, appId: appId, certId: "", manualPath: manualKey)
        try? FileManager.default.createDirectory(atPath: s.outDir, withIntermediateDirectories: true)

        let res = exportActions.withMaterializedKey(keyPath: keyPath, workDir: URL(fileURLWithPath: s.outDir)) { plainKey in
            nativeClient.downloadBundle(
                baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                token: token, applicationId: appId, ticket: ticket, bundleMode: bmode,
                keyPath: plainKey, outDir: s.outDir
            )
        }
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "下载失败"
            settingsStore.appendLog(level: "ERR", title: "download-bundle", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        settingsStore.appendLog(level: "OK", title: "download-bundle", detail: "证书包已落盘至 \(s.outDir)")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: ["out_dir": s.outDir], errMsg: "")
    }

    private func handleFetchAs(reqId: String, req: [String: Any], s: AppSettings, allowHost: String, token: String) -> String {
        let net = (req["network_code"] as? String) ?? ""
        let proto = (req["protocol_family"] as? String) ?? ""
        let asMode = (req["as_mode"] as? String) ?? "DUAL"
        let withCa = (req["include_ca"] as? Bool) ?? false
        let outDir = URL(fileURLWithPath: s.outDir).appendingPathComponent("as_certs", isDirectory: true).path
        try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

        let res = nativeClient.fetchAsCerts(
            baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
            token: token, networkCode: net, protocolFamily: proto,
            asMode: asMode, includeCa: withCa, outDir: outDir
        )
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "同步 AS 证书失败"
            settingsStore.appendLog(level: "ERR", title: "fetch-as", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        settingsStore.appendLog(level: "OK", title: "fetch-as \(net)", detail: "AS 证书已落盘至 \(outDir)")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: (res["data"] as? [String: Any]) ?? [:], errMsg: "")
    }

    private func handleRenew(reqId: String, req: [String: Any], s: AppSettings, allowHost: String, token: String) -> String {
        let certId = (req["certificate_id"] as? String) ?? ""
        let wipeOld = (req["wipe_old_sign_key"] as? Bool) ?? false
        let manualKey = ((req["old_key_path"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualKey.isEmpty && !isPickedKey(manualKey) {
            return makeReply(reqId: reqId, ok: false, code: -1, httpStatus: 0, data: [:], errMsg: "请通过系统文件选择器选择旧私钥")
        }
        let keyPath = exportActions.resolveArchivedKey(outDir: s.outDir, appId: "", certId: certId, manualPath: manualKey)
        if keyPath.isEmpty {
            return makeReply(reqId: reqId, ok: false, code: -3, httpStatus: 0, data: [:], errMsg: "未找到该证书对应的本机私钥，无法发起更新/续期")
        }

        let res = exportActions.withMaterializedKey(keyPath: keyPath, workDir: URL(fileURLWithPath: s.outDir)) { plainKey in
            if plainKey.isEmpty { return ["ok": false, "error": "解密本机归档私钥失败"] }
            return nativeClient.renewCertificate(
                baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                token: token, certificateId: certId, oldKeyPath: plainKey, outDir: s.outDir, wipeOldSignKey: false
            )
        }
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "换证/续期失败"
            settingsStore.appendLog(level: "ERR", title: "renew", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        let d = (res["data"] as? [String: Any]) ?? [:]
        if (d["action"] as? String) == "REKEY" {
            if wipeOld { settingsStore.secureDelete(URL(fileURLWithPath: keyPath)) }
            let newCertId = (d["new_certificate_id"] as? String) ?? ""
            let renewedURL = URL(fileURLWithPath: s.outDir).appendingPathComponent("renewed_key.der")
            let archived = CertExportActions.archivePrivateKey(settingsStore: settingsStore, outDir: s.outDir, idKey: newCertId, srcKeyURL: renewedURL)
            if !archived.isEmpty { settingsStore.recordKeyMapping(id: newCertId, keyPath: archived) }
        }
        settingsStore.appendLog(level: "OK", title: "renew", detail: "action=\(d["action"] ?? "") new=\(d["new_certificate_id"] ?? "")")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: d, errMsg: "")
    }

    private func handleVoucherMeta(reqId: String, action: String, req: [String: Any], s: AppSettings, allowHost: String, cfgAuthority: String) -> String {
        switch verifyAndExtractToken((req["input"] as? String) ?? "", cfgAuthority: cfgAuthority) {
        case .failure(let err):
            return makeReply(reqId: reqId, ok: false, code: -2, httpStatus: 0, data: [:], errMsg: err.localizedDescription)
        case .success(let tok):
            let raw = action == "voucher.scan_meta"
                ? nativeClient.getScanMeta(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, uploadToken: tok)
                : nativeClient.getVoucherMeta(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, voucherToken: tok)
            return forwardRaw(reqId: reqId, raw: raw)
        }
    }

    private func handleScanP10(reqId: String, req: [String: Any], s: AppSettings, allowHost: String, cfgAuthority: String) -> String {
        let tok: String
        switch verifyAndExtractToken((req["input"] as? String) ?? "", cfgAuthority: cfgAuthority) {
        case .failure(let err):
            return makeReply(reqId: reqId, ok: false, code: -2, httpStatus: 0, data: [:], errMsg: err.localizedDescription)
        case .success(let v):
            tok = v
        }
        let outDir = URL(fileURLWithPath: s.outDir).appendingPathComponent("scan_p10", isDirectory: true).path
        try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

        var isWapi1 = false
        let meta = nativeClient.getScanMeta(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, uploadToken: tok)
        if (meta["ok"] as? Bool) == true, let md = meta["data"] as? [String: Any] {
            let inner = (md["data"] as? [String: Any]) ?? md
            isWapi1 = isWapi1TemplateCode((inner["algorithm_suite"] as? String) ?? "")
        }

        let res = nativeClient.scanP10Upload(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, uploadToken: tok, isWapi1: isWapi1, outDir: outDir)
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "上传 P10 失败"
            settingsStore.appendLog(level: "ERR", title: "scan-p10", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        let d = (res["data"] as? [String: Any]) ?? [:]
        settingsStore.appendLog(level: "OK", title: "scan-p10", detail: "已上传精简 P10，短指纹 \(d["pubkey_fp"] ?? "")")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: d, errMsg: "")
    }

    private func handlePollScan(reqId: String, req: [String: Any], s: AppSettings, allowHost: String) -> String {
        let tok = (req["upload_token"] as? String) ?? ""
        let ticket = (req["download_ticket"] as? String) ?? ""
        let outDir = URL(fileURLWithPath: s.outDir).appendingPathComponent("scan_p10", isDirectory: true).path
        try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

        let res = nativeClient.pollScanResult(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, uploadToken: tok, ticket: ticket)
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "查询签发状态失败"
            settingsStore.appendLog(level: "ERR", title: "scan-poll", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        let outer = (res["data"] as? [String: Any]) ?? [:]
        let inner = (outer["data"] as? [String: Any]) ?? outer
        let state = (inner["state"] as? String) ?? ""
        let appId = (inner["application_id"] as? String) ?? ""
        var downloaded = false
        if state == "ISSUED" && !appId.isEmpty {
            let keyPath = URL(fileURLWithPath: outDir).appendingPathComponent("scan_p10_key.der").path
            let dl = nativeClient.downloadBundle(
                baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                token: "", applicationId: appId, ticket: ticket, bundleMode: "USER_AS",
                keyPath: keyPath, outDir: outDir
            )
            if (dl["ok"] as? Bool) == true {
                downloaded = true
                settingsStore.appendLog(level: "OK", title: "scan-download", detail: "证书包已下载并验真: \(outDir)")
            }
        }
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: [
            "state": state, "application_id": appId, "downloaded": downloaded, "out_dir": outDir
        ], errMsg: "")
    }

    private func handleRedeemVoucher(reqId: String, req: [String: Any], s: AppSettings, allowHost: String, cfgAuthority: String) -> String {
        let tok: String
        switch verifyAndExtractToken((req["input"] as? String) ?? "", cfgAuthority: cfgAuthority) {
        case .failure(let err):
            return makeReply(reqId: reqId, ok: false, code: -2, httpStatus: 0, data: [:], errMsg: err.localizedDescription)
        case .success(let v):
            tok = v
        }
        let code = (req["verify_code"] as? String) ?? ""
        let last4 = (req["phone_last4"] as? String) ?? ""
        let useP12 = (req["use_p12"] as? Bool) ?? false
        let p12Pass = (req["p12_passphrase"] as? String) ?? ""
        let outDir = URL(fileURLWithPath: s.outDir).appendingPathComponent("voucher", isDirectory: true).path
        try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

        var isWapi1 = false
        let meta = nativeClient.getVoucherMeta(baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify, voucherToken: tok)
        if (meta["ok"] as? Bool) == true, let md = meta["data"] as? [String: Any] {
            let inner = (md["data"] as? [String: Any]) ?? md
            isWapi1 = isWapi1TemplateCode((inner["algorithm_suite"] as? String) ?? "")
        }

        let res = nativeClient.redeemVoucher(
            baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
            voucherToken: tok, verifyCode: code, phoneLast4: last4,
            useP12: useP12, p12Passphrase: p12Pass, isWapi1: isWapi1, outDir: outDir
        )
        guard (res["ok"] as? Bool) == true else {
            let err = (res["error"] as? String) ?? "凭证兑换失败"
            settingsStore.appendLog(level: "ERR", title: "redeem-voucher", detail: err)
            return makeReply(reqId: reqId, ok: false, code: (res["code"] as? Int) ?? -3, httpStatus: (res["http_status"] as? Int) ?? 0, data: [:], errMsg: err)
        }
        let d = (res["data"] as? [String: Any]) ?? [:]
        let appId = (d["application_id"] as? String) ?? ""
        let state = (d["state"] as? String) ?? ""
        let ticket = (d["download_ticket"] as? String) ?? ""
        var downloaded = false
        if !useP12 && state == "ISSUED" && !appId.isEmpty {
            let keyPath = URL(fileURLWithPath: outDir).appendingPathComponent("voucher_key.der").path
            let dl = nativeClient.downloadBundle(
                baseUrl: s.serverUrl, allowHost: allowHost, insecure: s.insecureSkipVerify,
                token: "", applicationId: appId, ticket: ticket, bundleMode: "USER_AS",
                keyPath: keyPath, outDir: outDir
            )
            downloaded = (dl["ok"] as? Bool) == true
        }
        settingsStore.appendLog(level: "OK", title: "redeem-voucher", detail: "mode=\(d["delivery_mode"] ?? "") state=\(state)")
        return makeReply(reqId: reqId, ok: true, code: 0, httpStatus: 200, data: [
            "application_id": appId,
            "state": state,
            "delivery_mode": (d["delivery_mode"] as? String) ?? "",
            "pubkey_fp": (d["pubkey_fp"] as? String) ?? "",
            "downloaded": downloaded,
            "out_dir": outDir
        ], errMsg: "")
    }

    private func verifyAndExtractToken(_ rawInput: String, cfgAuthority: String) -> Result<String, Error> {
        let s = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty {
            return .failure(NSError(domain: "CIS", code: -1, userInfo: [NSLocalizedDescriptionKey: "请先扫码或输入凭证令牌"]))
        }
        let low = s.lowercased()
        if low.hasPrefix("http://") || low.hasPrefix("https://") {
            guard let parsed = parseHttpsHostPort(s),
                  parsed.1.caseInsensitiveCompare(cfgAuthority) == .orderedSame else {
                settingsStore.appendLog(level: "ERR", title: "主机校验拦截", detail: "二维码目标地址非当前配置的服务器，零网络发出")
                return .failure(NSError(domain: "CIS", code: -2, userInfo: [NSLocalizedDescriptionKey: "二维码目标地址与当前配置的 CIS 服务器不一致，已安全拦截"]))
            }
            guard let comps = URLComponents(string: s),
                  let tok = comps.queryItems?.first(where: { $0.name == "token" })?.value,
                  !tok.isEmpty else {
                return .failure(NSError(domain: "CIS", code: -1, userInfo: [NSLocalizedDescriptionKey: "二维码链接缺少 token 参数"]))
            }
            return .success(tok)
        }
        return .success(s)
    }
}
