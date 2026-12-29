// 中文模块说明：iOS 证书导出助手（支持默认写入 Documents/CIS_Certs 或用户通过“文件”选择器授权的目录）
import Foundation

struct ExportWriteResult {
    let ok: Bool
    let locationDesc: String
    let writtenFiles: [String]
    var error: String = ""
}

final class CertExportHelper {

    /// 默认导出目录（在 iOS“文件”App -> 我的 iPhone -> CIS 证书助手 -> CIS_Certs 中可直接查看）。
    var defaultExportURL: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let dir = docs.appendingPathComponent("CIS_Certs", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func makeTimestampTag() -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.dateFormat = "yyyyMMdd_HHmmss"
        return fmt.string(from: Date())
    }

    func exportFiles(_ files: [(String, URL)], targetDirURL: URL?) -> ExportWriteResult {
        guard !files.isEmpty else {
            return ExportWriteResult(ok: false, locationDesc: "", writtenFiles: [], error: "没有可导出的证书文件")
        }
        let fm = FileManager.default
        let dstDir = targetDirURL ?? defaultExportURL
        let needStop = targetDirURL?.startAccessingSecurityScopedResource() ?? false
        defer {
            if needStop { targetDirURL?.stopAccessingSecurityScopedResource() }
        }

        do {
            try fm.createDirectory(at: dstDir, withIntermediateDirectories: true)
        } catch {
            return ExportWriteResult(ok: false, locationDesc: "", writtenFiles: [], error: "无法创建导出目录：\(error.localizedDescription)")
        }

        var written: [String] = []
        for (targetName, srcURL) in files {
            let dst = dstDir.appendingPathComponent(targetName)
            do {
                if fm.fileExists(atPath: dst.path) {
                    try fm.removeItem(at: dst)
                }
                try fm.copyItem(at: srcURL, to: dst)
                written.append(targetName)
            } catch {
                return ExportWriteResult(ok: false, locationDesc: "", writtenFiles: written, error: "写入文件失败 \(targetName)：\(error.localizedDescription)")
            }
        }
        let desc = targetDirURL == nil ? "我的 iPhone/CIS 证书助手/CIS_Certs/" : "\(dstDir.lastPathComponent)/"
        return ExportWriteResult(ok: true, locationDesc: desc, writtenFiles: written)
    }
}

func isWapi1TemplateCode(_ tplOrAlg: String) -> Bool {
    let low = tplOrAlg.lowercased()
    return low.contains("wapi-1") || low.contains("wapi_1") || low.contains("wapi1") ||
        low.contains("ecdsa_custom") || low.contains("ecdsa192")
}
