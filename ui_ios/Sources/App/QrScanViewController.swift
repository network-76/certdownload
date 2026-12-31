// 中文模块说明：基于 AVFoundation 的纯离线二维码扫描界面（零第三方依赖）
import AVFoundation
import UIKit

final class QrScanViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {

    var onResult: ((Bool, String, String) -> Void)?

    private let captureSession = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var finished = false

    private let hintLabel: UILabel = {
        let lbl = UILabel()
        lbl.text = "将二维码放入框内自动扫描"
        lbl.textColor = .white
        lbl.font = .systemFont(ofSize: 15, weight: .medium)
        lbl.textAlignment = .center
        lbl.translatesAutoresizingMaskIntoConstraints = false
        return lbl
    }()

    private let frameView: UIView = {
        let v = UIView()
        v.layer.borderColor = UIColor.systemBlue.cgColor
        v.layer.borderWidth = 2.5
        v.layer.cornerRadius = 16
        v.translatesAutoresizingMaskIntoConstraints = false
        return v
    }()

    private let cancelButton: UIButton = {
        let btn = UIButton(type: .system)
        btn.setTitle("取消", for: .normal)
        btn.setTitleColor(.white, for: .normal)
        btn.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
        btn.backgroundColor = UIColor.black.withAlphaComponent(0.55)
        btn.layer.cornerRadius = 22
        btn.translatesAutoresizingMaskIntoConstraints = false
        return btn
    }()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        setupLayout()
        checkPermissionAndStart()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopSession()
    }

    private func setupLayout() {
        view.addSubview(frameView)
        view.addSubview(hintLabel)
        view.addSubview(cancelButton)
        cancelButton.addTarget(self, action: #selector(handleCancel), for: .touchUpInside)

        NSLayoutConstraint.activate([
            frameView.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            frameView.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -24),
            frameView.widthAnchor.constraint(equalToConstant: 240),
            frameView.heightAnchor.constraint(equalToConstant: 240),

            hintLabel.topAnchor.constraint(equalTo: frameView.bottomAnchor, constant: 20),
            hintLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),

            cancelButton.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -28),
            cancelButton.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            cancelButton.widthAnchor.constraint(equalToConstant: 120),
            cancelButton.heightAnchor.constraint(equalToConstant: 44)
        ])
    }

    private func checkPermissionAndStart() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            startCamera()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    if granted {
                        self.startCamera()
                    } else {
                        self.finish(ok: false, text: "", err: "未授予相机权限，无法扫码")
                    }
                }
            }
        default:
            finish(ok: false, text: "", err: "未授予相机权限，请在系统设置中开启")
        }
    }

    private func startCamera() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              captureSession.canAddInput(input) else {
            finish(ok: false, text: "", err: "当前设备不支持相机或初始化失败")
            return
        }
        captureSession.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard captureSession.canAddOutput(output) else {
            finish(ok: false, text: "", err: "无法配置二维码识别输出")
            return
        }
        captureSession.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: captureSession)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.insertSublayer(layer, at: 0)
        previewLayer = layer

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.captureSession.startRunning()
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !finished,
              let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let val = obj.stringValue, !val.isEmpty else { return }
        finish(ok: true, text: val, err: "")
    }

    @objc private func handleCancel() {
        finish(ok: false, text: "", err: "已取消扫码")
    }

    private func stopSession() {
        if captureSession.isRunning {
            DispatchQueue.global(qos: .background).async { [weak self] in
                self?.captureSession.stopRunning()
            }
        }
    }

    private func finish(ok: Bool, text: String, err: String) {
        guard !finished else { return }
        finished = true
        stopSession()
        let cb = onResult
        onResult = nil
        dismiss(animated: true) {
            cb?(ok, text, err)
        }
    }
}

