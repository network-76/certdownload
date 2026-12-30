// 中文模块说明：主界面控制器，承载 WKWebView（自定义 Scheme 加载本地 ui_shared/）与系统原生弹窗/选择器
import UIKit
import UniformTypeIdentifiers
import WebKit

/// 拦截 cis-local://cis-demo.local/... 并从 App Bundle Resources/ui/ 提供静态前端资源。
private final class LocalUiSchemeHandler: NSObject, WKURLSchemeHandler {

    private static let mimeTypes: [String: String] = [
        "html": "text/html; charset=utf-8",
        "js": "application/javascript; charset=utf-8",
        "css": "text/css; charset=utf-8",
        "svg": "image/svg+xml",
        "png": "image/png",
        "json": "application/json; charset=utf-8"
    ]

    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url else {
            urlSchemeTask.didFailWithError(NSError(domain: "CIS", code: 404))
            return
        }
        var rel = url.path
        if rel.hasPrefix("/") { rel.removeFirst() }
        if rel.isEmpty { rel = "index.html" }

        // 严格防路径穿越
        if rel.contains("..") {
            urlSchemeTask.didFailWithError(NSError(domain: "CIS", code: 403))
            return
        }

        guard let bundleUi = Bundle.main.resourceURL?.appendingPathComponent("ui", isDirectory: true) else {
            urlSchemeTask.didFailWithError(NSError(domain: "CIS", code: 404))
            return
        }
        let fileURL = bundleUi.appendingPathComponent(rel)
        guard let data = try? Data(contentsOf: fileURL) else {
            urlSchemeTask.didFailWithError(NSError(domain: "CIS", code: 404))
            return
        }
        let ext = fileURL.pathExtension.lowercased()
        let mime = Self.mimeTypes[ext] ?? "application/octet-stream"
        let resp = HTTPURLResponse(
            url: url,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": mime, "Content-Length": "\(data.count)"]
        )!
        urlSchemeTask.didReceive(resp)
        urlSchemeTask.didReceive(data)
        urlSchemeTask.didFinish()
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {}
}

final class MainViewController: UIViewController, WKScriptMessageHandler, WKNavigationDelegate, UIDocumentPickerDelegate, HostUiDelegate {

    private let appOrigin = "cis-local://cis-demo.local/"
    private var webView: WKWebView!
    private var settingsStore: AppSettingsStore!
    private var httpManager: HttpClientManager!
    private var nativeClient: NativeCisClient!
    private var exportHelper: CertExportHelper!
    private var bridge: WebBridge!

    private var pendingFileCallback: ((Bool, String, String) -> Void)?
    private var pendingDirCallback: ((Bool, URL?, String, String) -> Void)?
    private var pickingDirectory = false

    private let appBgColor = UIColor(red: 239.0 / 255.0, green: 236.0 / 255.0, blue: 230.0 / 255.0, alpha: 1.0)

    override var preferredStatusBarStyle: UIStatusBarStyle {
        return .darkContent
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = appBgColor

        settingsStore = AppSettingsStore()
        httpManager = HttpClientManager()
        nativeClient = NativeCisClient(httpManager: httpManager)
        exportHelper = CertExportHelper()
        bridge = WebBridge(
            settingsStore: settingsStore,
            httpManager: httpManager,
            nativeClient: nativeClient,
            exportHelper: exportHelper,
            uiDelegate: self
        )

        setupWebView()
        if let startURL = URL(string: "\(appOrigin)index.html") {
            webView.load(URLRequest(url: startURL))
        }
    }

    deinit {
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: "cisBridge")
        bridge?.destroy()
    }

    private func setupWebView() {
        let controller = WKUserContentController()
        controller.add(self, name: "cisBridge")

        let cfg = WKWebViewConfiguration()
        cfg.userContentController = controller
        cfg.setURLSchemeHandler(LocalUiSchemeHandler(), forURLScheme: "cis-local")
        cfg.preferences.javaScriptCanOpenWindowsAutomatically = false

        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.navigationDelegate = self
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.isOpaque = false
        webView.backgroundColor = appBgColor
        webView.scrollView.backgroundColor = appBgColor
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.scrollView.bounces = false
        view.addSubview(webView)

        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "cisBridge",
              let dict = message.body as? [String: Any] else { return }
        bridge.handleMessage(dict)
    }

    // MARK: - WKNavigationDelegate

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        // 严格拦截一切外部导航，仅允许本 App 内置 cis-local://cis-demo.local 域
        if url.scheme?.lowercased() == "cis-local" && url.host?.lowercased() == "cis-demo.local" {
            decisionHandler(.allow)
        } else {
            decisionHandler(.cancel)
        }
    }

    // MARK: - HostUiDelegate

    func sendReplyToWeb(_ replyJson: String) {
        guard let encoded = replyJson.data(using: .utf8),
              let b64 = String(data: encoded.base64EncodedData(), encoding: .ascii) else { return }
        let js = "(function(){try{var s=decodeURIComponent(escape(atob('\(b64)')));window.__cisReceiveHostMessage&&window.__cisReceiveHostMessage(s);}catch(e){}})();"
        DispatchQueue.main.async { [weak self] in
            self?.webView?.evaluateJavaScript(js, completionHandler: nil)
        }
    }

    func launchFilePicker(kind: String, completion: @escaping (Bool, String, String) -> Void) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            self.pickingDirectory = false
            self.pendingFileCallback = completion
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.data, .item], asCopy: true)
            picker.delegate = self
            picker.allowsMultipleSelection = false
            self.present(picker, animated: true)
        }
    }

    func launchDirPicker(completion: @escaping (Bool, URL?, String, String) -> Void) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            self.pickingDirectory = true
            self.pendingDirCallback = completion
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.folder])
            picker.delegate = self
            picker.allowsMultipleSelection = false
            self.present(picker, animated: true)
        }
    }

    func launchQrScanner(completion: @escaping (Bool, String, String) -> Void) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            let vc = QrScanViewController()
            vc.modalPresentationStyle = .fullScreen
            vc.onResult = completion
            self.present(vc, animated: true)
        }
    }

    func showOutputDirSummary(_ dirPath: String) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            let fm = FileManager.default
            let items = (try? fm.contentsOfDirectory(atPath: dirPath))?.sorted() ?? []
            let msg = items.isEmpty
                ? "目录为空：\n\(dirPath)"
                : "可在「文件 → 我的 iPhone → CIS 证书助手」查看。\n共 \(items.count) 项：\n" + items.prefix(12).joined(separator: "\n")
            let alert = UIAlertController(title: "本地证书目录", message: msg, preferredStyle: .alert)
            if !items.isEmpty {
                alert.addAction(UIAlertAction(title: "分享导出目录", style: .default) { _ in
                    let urls = items.prefix(8).map { URL(fileURLWithPath: dirPath).appendingPathComponent($0) }
                    let share = UIActivityViewController(activityItems: urls, applicationActivities: nil)
                    self.present(share, animated: true)
                })
            }
            alert.addAction(UIAlertAction(title: "知道了", style: .cancel))
            self.present(alert, animated: true)
        }
    }

    // MARK: - UIDocumentPickerDelegate

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first else {
            documentPickerWasCancelled(controller)
            return
        }
        if pickingDirectory {
            let cb = pendingDirCallback
            pendingDirCallback = nil
            cb?(true, url, url.lastPathComponent, "")
        } else {
            let cb = pendingFileCallback
            pendingFileCallback = nil
            // 将选中文件复制到 App 临时目录，确保脱离 picker 后仍可稳定读取
            let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("cis_pick", isDirectory: true)
            try? FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
            let dst = tmpDir.appendingPathComponent(url.lastPathComponent)
            try? FileManager.default.removeItem(at: dst)
            do {
                try FileManager.default.copyItem(at: url, to: dst)
                cb?(true, dst.path, "")
            } catch {
                cb?(false, "", "复制所选文件失败：\(error.localizedDescription)")
            }
        }
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        if pickingDirectory {
            let cb = pendingDirCallback
            pendingDirCallback = nil
            cb?(false, nil, "", "已取消选择目录")
        } else {
            let cb = pendingFileCallback
            pendingFileCallback = nil
            cb?(false, "", "已取消选择文件")
        }
    }
}

