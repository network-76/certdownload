// 中文模块说明：URLSession 网络传输与 App 私有 HTTPS 根 CA 信任库管理（禁用重定向、强制 TLS 1.2+）
import CommonCrypto
import Foundation
import Security

struct CaCertInfo {
    let subject: String
    let issuer: String
    let notBefore: String
    let notAfter: String
    let sha256Colon: String
    let cerPath: String
    let trusted: Bool
}

struct IosHttpResponse {
    let status: Int
    let body: String
    let error: String
}

/// 负责全部 HTTPS 请求执行与 App 私有根 CA 信任锚点持久化。
final class HttpClientManager: NSObject {

    private let trustedCaURL: URL
    private let pendingCaURL: URL
    private let lock = NSLock()

    private var trustedCaCert: SecCertificate?
    private var trustedCaFingerprint: String = ""
    private var pendingCaDer: Data?

    override init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        trustedCaURL = docs.appendingPathComponent("trusted_https_root_ca.cer")
        pendingCaURL = docs.appendingPathComponent("pending_https_root_ca.cer")
        super.init()
        loadSavedTrustedCa()
    }

    private func loadSavedTrustedCa() {
        guard let raw = try? Data(contentsOf: trustedCaURL),
              let cert = parseCertificate(raw) else { return }
        let der = SecCertificateCopyData(cert) as Data
        lock.lock()
        trustedCaCert = cert
        trustedCaFingerprint = sha256Colon(der)
        lock.unlock()
    }

    func isCaTrusted(expectedFp: String) -> Bool {
        lock.lock()
        let cert = trustedCaCert
        let fp = trustedCaFingerprint
        lock.unlock()
        guard cert != nil, !fp.isEmpty else { return false }
        return expectedFp.isEmpty || fp.caseInsensitiveCompare(expectedFp) == .orderedSame
    }

    func currentTrustedFingerprint() -> String {
        lock.lock()
        defer { lock.unlock() }
        return trustedCaFingerprint
    }

    /// 判断 URL 是否属于需要登录鉴权的员工 CA 下载链接。
    private func isEmployeeCaUrl(_ url: String) -> Bool {
        return url.contains("/api/v1/certificates/") || url.contains("/api/v1/auto-enroll/ca/")
    }

    /// 提取 https://<host>[:<port>] 来源标识用于同源校验（归一化省略的 :443 默认端口）。
    private func extractHttpsOrigin(_ url: String) -> String? {
        guard let comps = URLComponents(string: url),
              comps.scheme?.lowercased() == "https",
              let host = comps.host, !host.isEmpty else { return nil }
        let portPart = comps.port.flatMap { $0 == 443 ? nil : ":\($0)" } ?? ""
        return "https://\(host.lowercased())\(portPart)"
    }

    /// 在线引导下载服务器私有根 CA（区分公开与员工链接，无兜底；随后必须人工核对 SHA-256 指纹）。
    func downloadAndInspectCa(serverUrl: String, customUrl: String = "", bearerToken: String = "") -> Result<CaCertInfo, Error> {
        let trimmedCustom = customUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetUrlStr: String
        if !trimmedCustom.isEmpty {
            targetUrlStr = trimmedCustom
        } else {
            guard let comps = URLComponents(string: serverUrl),
                  comps.scheme?.lowercased() == "https",
                  let host = comps.host, !host.isEmpty else {
                return .failure(NSError(domain: "CIS", code: -2, userInfo: [NSLocalizedDescriptionKey: "根 CA 下载地址必须为合法的 https:// 地址"]))
            }
            let trimmed = serverUrl.hasSuffix("/") ? String(serverUrl.dropLast()) : serverUrl
            targetUrlStr = "\(trimmed)/ca/https-root.cer"
        }

        guard let targetURL = URL(string: targetUrlStr),
              targetURL.scheme?.lowercased() == "https",
              let dstHost = targetURL.host, !dstHost.isEmpty else {
            return .failure(NSError(domain: "CIS", code: -2, userInfo: [NSLocalizedDescriptionKey: "根 CA URL 格式无效（须为 https://）"]))
        }

        var headers: [String: String] = [:]
        if isEmployeeCaUrl(targetUrlStr) {
            if bearerToken.isEmpty {
                return .failure(NSError(domain: "CIS", code: -3, userInfo: [NSLocalizedDescriptionKey: "该链接需员工登录后下载，请先在上方登录"]))
            }
            guard let srvOrigin = extractHttpsOrigin(serverUrl),
                  let dstOrigin = extractHttpsOrigin(targetUrlStr),
                  srvOrigin == dstOrigin else {
                return .failure(NSError(domain: "CIS", code: -4, userInfo: [NSLocalizedDescriptionKey: "出于安全考虑，仅允许向当前已登录的 CIS 服务器同源地址发送登录凭证"]))
            }
            headers["Authorization"] = "Bearer \(bearerToken)"
        }

        let resp = performSyncDataRequest(
            url: targetURL,
            method: "GET",
            headers: headers,
            body: nil,
            insecureSkipVerify: true,
            timeoutSec: 10
        )
        if !resp.error.isEmpty {
            return .failure(NSError(domain: "CIS", code: -5, userInfo: [NSLocalizedDescriptionKey: resp.error]))
        }
        guard resp.status == 200 else {
            return .failure(NSError(domain: "CIS", code: resp.status, userInfo: [NSLocalizedDescriptionKey: "服务端返回 HTTP \(resp.status)（可点击「本地导入」加载管理员分发的根 CA）"]))
        }
        guard !resp.data.isEmpty, resp.data.count <= 65536 else {
            return .failure(NSError(domain: "CIS", code: -5, userInfo: [NSLocalizedDescriptionKey: "下载到的根 CA 文件为空或体积异常"]))
        }
        return inspectAndStageCa(resp.data)
    }

    func importAndInspectCa(filePath: String) -> Result<CaCertInfo, Error> {
        let url = URL(fileURLWithPath: filePath)
        guard let data = try? Data(contentsOf: url), !data.isEmpty, data.count <= 65536 else {
            return .failure(NSError(domain: "CIS", code: -5, userInfo: [NSLocalizedDescriptionKey: "所选 CA 文件无效或体积超出限制"]))
        }
        return inspectAndStageCa(data)
    }

    func commitPendingCaTrust() -> Result<String, Error> {
        lock.lock()
        let staged = pendingCaDer
        lock.unlock()
        guard let raw = staged ?? (try? Data(contentsOf: pendingCaURL)),
              let cert = parseCertificate(raw) else {
            return .failure(NSError(domain: "CIS", code: -5, userInfo: [NSLocalizedDescriptionKey: "未找到待信任的根 CA 证书"]))
        }
        let der = SecCertificateCopyData(cert) as Data
        do {
            try der.write(to: trustedCaURL, options: [.atomic, .completeFileProtection])
        } catch {
            return .failure(error)
        }
        let fp = sha256Colon(der)
        lock.lock()
        trustedCaCert = cert
        trustedCaFingerprint = fp
        lock.unlock()
        return .success(fp)
    }

    func executeJsonRequest(
        url: String,
        method: String,
        bearerToken: String?,
        extraHeader: String?,
        jsonBody: String?,
        insecureSkipVerify: Bool,
        timeoutSec: Int
    ) -> IosHttpResponse {
        guard let targetURL = URL(string: url) else {
            return IosHttpResponse(status: 0, body: "", error: "URL 格式无效")
        }
        var headers: [String: String] = ["Accept": "application/json"]
        if let tok = bearerToken, !tok.isEmpty {
            if tok.contains("\r") || tok.contains("\n") {
                return IosHttpResponse(status: 0, body: "", error: "令牌包含非法控制字符")
            }
            headers["Authorization"] = "Bearer \(tok)"
        }
        if let extra = extraHeader, !extra.isEmpty {
            if extra.contains("\r") || extra.contains("\n") {
                return IosHttpResponse(status: 0, body: "", error: "扩展请求头包含非法控制字符")
            }
            if let sep = extra.firstIndex(of: ":") {
                let k = extra[..<sep].trimmingCharacters(in: .whitespaces)
                let v = extra[extra.index(after: sep)...].trimmingCharacters(in: .whitespaces)
                if !k.isEmpty { headers[k] = v }
            }
        }
        let upper = method.uppercased()
        let bodyData: Data?
        if let jb = jsonBody {
            bodyData = jb.data(using: .utf8)
            headers["Content-Type"] = "application/json; charset=utf-8"
        } else if upper == "POST" || upper == "PUT" || upper == "PATCH" {
            bodyData = Data()
            headers["Content-Type"] = "application/json; charset=utf-8"
        } else {
            bodyData = nil
        }

        let res = performSyncDataRequest(
            url: targetURL,
            method: upper,
            headers: headers,
            body: bodyData,
            insecureSkipVerify: insecureSkipVerify,
            timeoutSec: TimeInterval(max(5, min(60, timeoutSec)))
        )
        let text = String(data: res.data, encoding: .utf8) ?? ""
        return IosHttpResponse(status: res.status, body: text, error: res.error)
    }

    private func inspectAndStageCa(_ rawBytes: Data) -> Result<CaCertInfo, Error> {
        guard let cert = parseCertificate(rawBytes) else {
            return .failure(NSError(domain: "CIS", code: -5, userInfo: [NSLocalizedDescriptionKey: "无法解析为有效的 X.509 根 CA 证书（支持 DER/PEM）"]))
        }
        let der = SecCertificateCopyData(cert) as Data
        do {
            try der.write(to: pendingCaURL, options: [.atomic, .completeFileProtection])
        } catch {
            return .failure(error)
        }
        let fp = sha256Colon(der)
        lock.lock()
        pendingCaDer = der
        lock.unlock()

        let summary = (SecCertificateCopySubjectSummary(cert) as String?) ?? "CIS Root CA"
        let info = CaCertInfo(
            subject: summary,
            issuer: summary,
            notBefore: "见证书详情",
            notAfter: "见证书详情",
            sha256Colon: fp,
            cerPath: pendingCaURL.path,
            trusted: isCaTrusted(expectedFp: fp)
        )
        return .success(info)
    }

    /// 兼容 DER 与 PEM 格式解析 X.509 证书。
    private func parseCertificate(_ raw: Data) -> SecCertificate? {
        if let derCert = SecCertificateCreateWithData(nil, raw as CFData) {
            return derCert
        }
        guard let text = String(data: raw, encoding: .ascii),
              let beginRange = text.range(of: "-----BEGIN CERTIFICATE-----"),
              let endRange = text.range(of: "-----END CERTIFICATE-----"),
              beginRange.upperBound < endRange.lowerBound else {
            return nil
        }
        let b64 = text[beginRange.upperBound..<endRange.lowerBound]
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: " ", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let der = Data(base64Encoded: b64) else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData)
    }

    private func sha256Colon(_ data: Data) -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { buf in
            _ = CC_SHA256(buf.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    private func performSyncDataRequest(
        url: URL,
        method: String,
        headers: [String: String],
        body: Data?,
        insecureSkipVerify: Bool,
        timeoutSec: TimeInterval
    ) -> (status: Int, data: Data, error: String) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeoutSec
        cfg.timeoutIntervalForResource = timeoutSec
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData

        lock.lock()
        let privCa = trustedCaCert
        lock.unlock()

        let delegate = SessionTrustDelegate(privateCa: privCa, insecureSkipVerify: insecureSkipVerify)
        let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        var req = URLRequest(url: url, timeoutInterval: timeoutSec)
        req.httpMethod = method
        headers.forEach { req.setValue($0.value, forHTTPHeaderField: $0.key) }
        req.httpBody = body

        let sem = DispatchSemaphore(value: 0)
        var outStatus = 0
        var outData = Data()
        var outErr = ""

        session.dataTask(with: req) { data, response, err in
            if let http = response as? HTTPURLResponse {
                outStatus = http.statusCode
            }
            if let d = data { outData = d }
            if let e = err {
                outErr = e.localizedDescription
            }
            sem.signal()
        }.resume()

        _ = sem.wait(timeout: .now() + timeoutSec + 5)
        return (outStatus, outData, outErr)
    }
}

/// URLSession 委托：禁用重定向，按私有根 CA 或显式联调开关评估 TLS 服务端证书。
private final class SessionTrustDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate {

    private let privateCa: SecCertificate?
    private let insecureSkipVerify: Bool

    init(privateCa: SecCertificate?, insecureSkipVerify: Bool) {
        self.privateCa = privateCa
        self.insecureSkipVerify = insecureSkipVerify
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // 严禁自动跟随重定向，与 Android/Windows 保持一致
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        if insecureSkipVerify {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }

        guard let ca = privateCa else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        // 先尝试仅用 App 私有根 CA 校验；失败则回退系统默认根锚点
        SecTrustSetAnchorCertificates(trust, [ca] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, false)
        var cfErr: CFError?
        if SecTrustEvaluateWithError(trust, &cfErr) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

