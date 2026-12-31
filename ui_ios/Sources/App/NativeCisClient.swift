// 中文模块说明：封装 C SDK 桥接调用，绑定线程局部 URLSession 回调并统一转换为 Swift 字典
import Foundation

/// C 函数指针回调：将 C SDK 的 HTTP 请求转交给 HttpClientManager 执行。
private func iosHttpCallback(
    ctx: UnsafeMutableRawPointer?,
    url: UnsafePointer<CChar>?,
    method: UnsafePointer<CChar>?,
    bearerToken: UnsafePointer<CChar>?,
    extraHeader: UnsafePointer<CChar>?,
    jsonBody: UnsafePointer<CChar>?,
    insecureSkipVerify: Int32,
    timeoutSec: Int
) -> cis_ios_http_result_t {
    var result = cis_ios_http_result_t(status: 0, body: nil, error: nil)
    guard let ctx = ctx else {
        result.error = strdup("HTTP 回调上下文为空")
        return result
    }
    let manager = Unmanaged<HttpClientManager>.fromOpaque(ctx).takeUnretainedValue()
    let resp = manager.executeJsonRequest(
        url: url.map { String(cString: $0) } ?? "",
        method: method.map { String(cString: $0) } ?? "GET",
        bearerToken: bearerToken.map { String(cString: $0) },
        extraHeader: extraHeader.map { String(cString: $0) },
        jsonBody: jsonBody.map { String(cString: $0) },
        insecureSkipVerify: insecureSkipVerify != 0,
        timeoutSec: timeoutSec
    )
    result.status = Int32(resp.status)
    if !resp.body.isEmpty { result.body = strdup(resp.body) }
    if !resp.error.isEmpty { result.error = strdup(resp.error) }
    return result
}

final class NativeCisClient {

    private let httpManager: HttpClientManager

    init(httpManager: HttpClientManager) {
        self.httpManager = httpManager
    }

    func backendName() -> String {
        guard let p = cis_ios_backend_name() else { return "tongsuo" }
        return String(cString: p)
    }

    private func withHttpBinding(_ block: () -> UnsafeMutablePointer<CChar>?) -> [String: Any] {
        let ctx = Unmanaged.passUnretained(httpManager).toOpaque()
        cis_ios_http_bind(iosHttpCallback, ctx)
        defer { cis_ios_http_unbind() }
        guard let cstr = block() else {
            return ["ok": false, "code": -1, "http_status": 0, "data": [String: Any](), "error": "原生桥接返回空指针"]
        }
        defer { cis_ios_free(cstr) }
        let json = String(cString: cstr)
        guard let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ["ok": false, "code": -1, "http_status": 0, "data": [String: Any](), "error": "原生返回 JSON 解析失败"]
        }
        return obj
    }

    func authDirectory(baseUrl: String, allowHost: String, insecure: Bool, loginName: String, password: String) -> [String: Any] {
        return withHttpBinding {
            cis_ios_auth_directory(baseUrl, allowHost, insecure ? 1 : 0, loginName, password)
        }
    }

    func fetchProfile(baseUrl: String, allowHost: String, insecure: Bool, token: String) -> [String: Any] {
        return withHttpBinding {
            cis_ios_fetch_profile(baseUrl, allowHost, insecure ? 1 : 0, token)
        }
    }

    func enroll(
        baseUrl: String, allowHost: String, insecure: Bool, token: String,
        templateCode: String, protocolRole: String, certType: String,
        deviceUuid: String, networkCode: String, validityDays: Int,
        idempotencyKey: String, isWapi1: Bool, outDir: String,
        clientDeviceId: String = "", clientDeviceName: String = "", clientPlatform: String = "IOS"
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_enroll(
                baseUrl, allowHost, insecure ? 1 : 0, token,
                templateCode, protocolRole, certType, deviceUuid, networkCode,
                Int32(validityDays), idempotencyKey, isWapi1 ? 1 : 0, outDir,
                clientDeviceId, clientDeviceName, clientPlatform
            )
        }
    }

    func downloadBundle(
        baseUrl: String, allowHost: String, insecure: Bool, token: String,
        applicationId: String, ticket: String, bundleMode: String,
        keyPath: String, outDir: String
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_download_bundle(
                baseUrl, allowHost, insecure ? 1 : 0, token,
                applicationId, ticket, bundleMode, keyPath, outDir
            )
        }
    }

    func listCerts(
        baseUrl: String, allowHost: String, insecure: Bool, token: String,
        state: String, networkCode: String, limit: Int
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_list_certs(baseUrl, allowHost, insecure ? 1 : 0, token, state, networkCode, Int32(limit))
        }
    }

    func fetchAsCerts(
        baseUrl: String, allowHost: String, insecure: Bool, token: String,
        networkCode: String, protocolFamily: String, asMode: String,
        includeCa: Bool, outDir: String
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_fetch_as_certs(
                baseUrl, allowHost, insecure ? 1 : 0, token,
                networkCode, protocolFamily, asMode, includeCa ? 1 : 0, outDir
            )
        }
    }

    func getScanMeta(baseUrl: String, allowHost: String, insecure: Bool, uploadToken: String) -> [String: Any] {
        return withHttpBinding {
            cis_ios_get_scan_meta(baseUrl, allowHost, insecure ? 1 : 0, uploadToken)
        }
    }

    func scanP10Upload(
        baseUrl: String, allowHost: String, insecure: Bool,
        uploadToken: String, isWapi1: Bool, outDir: String
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_scan_p10_upload(baseUrl, allowHost, insecure ? 1 : 0, uploadToken, isWapi1 ? 1 : 0, outDir)
        }
    }

    func pollScanResult(
        baseUrl: String, allowHost: String, insecure: Bool,
        uploadToken: String, ticket: String
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_poll_scan_result(baseUrl, allowHost, insecure ? 1 : 0, uploadToken, ticket)
        }
    }

    func getVoucherMeta(baseUrl: String, allowHost: String, insecure: Bool, voucherToken: String) -> [String: Any] {
        return withHttpBinding {
            cis_ios_get_voucher_meta(baseUrl, allowHost, insecure ? 1 : 0, voucherToken)
        }
    }

    func redeemVoucher(
        baseUrl: String, allowHost: String, insecure: Bool,
        voucherToken: String, verifyCode: String, phoneLast4: String,
        useP12: Bool, p12Passphrase: String, isWapi1: Bool, outDir: String
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_redeem_voucher(
                baseUrl, allowHost, insecure ? 1 : 0,
                voucherToken, verifyCode, phoneLast4,
                useP12 ? 1 : 0, p12Passphrase, isWapi1 ? 1 : 0, outDir
            )
        }
    }

    func renewCertificate(
        baseUrl: String, allowHost: String, insecure: Bool, token: String,
        certificateId: String, oldKeyPath: String, outDir: String, wipeOldSignKey: Bool,
        clientDeviceId: String = "", clientDeviceName: String = "", clientPlatform: String = "IOS"
    ) -> [String: Any] {
        return withHttpBinding {
            cis_ios_renew_certificate(
                baseUrl, allowHost, insecure ? 1 : 0, token,
                certificateId, oldKeyPath, outDir, wipeOldSignKey ? 1 : 0,
                clientDeviceId, clientDeviceName, clientPlatform
            )
        }
    }

    func exportP12(
        profile: String, privKeyPath: String, userCertPath: String,
        extraCertPaths: [String], passphrase: String, friendlyName: String, outP12Path: String
    ) -> [String: Any] {
        var cPtrs: [UnsafePointer<CChar>?] = []
        let duped = extraCertPaths.map { strdup($0) }
        defer { duped.forEach { if let p = $0 { free(p) } } }
        cPtrs = duped.map { $0.map { UnsafePointer($0) } }

        guard let raw = cPtrs.withUnsafeBufferPointer({ buf in
            cis_ios_export_p12(
                profile, privKeyPath, userCertPath,
                buf.count > 0 ? buf.baseAddress : nil, buf.count,
                passphrase, friendlyName, outP12Path
            )
        }) else {
            return ["ok": false, "code": -1, "error": "P12 导出桥接返回空指针"]
        }
        defer { cis_ios_free(raw) }
        let json = String(cString: raw)
        guard let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ["ok": false, "code": -1, "error": "P12 导出结果解析失败"]
        }
        return obj
    }
}

