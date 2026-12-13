import AVFoundation
import Flutter
import UIKit

/// A child of the protected chat view, never a separate camera window.
final class PrivatePhotoCamera: UIViewController, AVCapturePhotoCaptureDelegate {
  private let session = AVCaptureSession()
  private let output = AVCapturePhotoOutput()
  private let queue = DispatchQueue(label: "app.layergram.photo")
  private lazy var preview = AVCaptureVideoPreviewLayer(session: session)
  private let shutter = UIButton(type: .system)
  private var completion: FlutterResult?

  func open(in host: UIViewController, label: String, result: @escaping FlutterResult) {
    completion = result
    host.view.endEditing(true)
    host.addChild(self)
    view.frame = host.view.bounds
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    host.view.addSubview(view)
    didMove(toParent: host)
    shutter.setTitle(label, for: .normal)
    AVCaptureDevice.requestAccess(for: .video) { [weak self] allowed in
      DispatchQueue.main.async {
        guard let self, self.completion != nil else { return }
        guard allowed else {
          self.finish(FlutterError(code: "denied", message: nil, details: nil))
          return
        }
        self.start()
      }
    }
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
    preview.videoGravity = .resizeAspect
    view.layer.addSublayer(preview)
    shutter.isEnabled = false
    shutter.addTarget(self, action: #selector(capture), for: .touchUpInside)
    let close = UIButton(type: .close)
    close.addTarget(self, action: #selector(cancel), for: .touchUpInside)
    let controls = UIStackView(arrangedSubviews: [close, shutter])
    controls.spacing = 28
    controls.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(controls)
    NSLayoutConstraint.activate([
      controls.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      controls.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -12),
      controls.heightAnchor.constraint(equalToConstant: 48)
    ])
  }

  private func start() {
    let session = self.session
    let output = self.output
    queue.async { [weak self] in
      guard let camera = AVCaptureDevice.default(for: .video),
            let input = try? AVCaptureDeviceInput(device: camera),
            session.canAddInput(input) else {
        DispatchQueue.main.async { self?.failed() }
        return
      }
      session.addInput(input)
      if session.canSetSessionPreset(.hd1280x720) { session.sessionPreset = .hd1280x720 }
      guard session.canAddOutput(output) else {
        DispatchQueue.main.async { self?.failed() }
        return
      }
      session.addOutput(output)
      session.startRunning()
      let running = session.isRunning
      DispatchQueue.main.async {
        guard let self, self.completion != nil else { return }
        guard running else { self.failed(); return }
        self.view.setNeedsLayout()
        self.shutter.isEnabled = true
      }
    }
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    preview.frame = view.bounds.inset(by: view.safeAreaInsets).insetBy(dx: 0, dy: 66)
    guard shutter.isEnabled else { return }
    let orientation = view.window?.windowScene?.interfaceOrientation ?? .portrait
    let rotation = AVCaptureVideoOrientation(rawValue: orientation.rawValue) ?? .portrait
    preview.connection?.videoOrientation = rotation
    output.connection(with: .video)?.videoOrientation = rotation
  }

  @objc private func capture() {
    guard shutter.isEnabled, completion != nil else { return }
    shutter.isEnabled = false
    guard session.isRunning, output.connection(with: .video)?.isActive == true else {
      failed()
      return
    }
    let settings = AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg])
    output.capturePhoto(with: settings, delegate: self)
  }

  func photoOutput(_ output: AVCapturePhotoOutput, didFinishProcessingPhoto photo: AVCapturePhoto,
                   error: Error?) {
    guard error == nil, let data = photo.fileDataRepresentation() else {
      DispatchQueue.main.async { [weak self] in self?.failed() }
      return
    }
    DispatchQueue.main.async { [weak self] in self?.finish(FlutterStandardTypedData(bytes: data)) }
  }

  @objc func cancel() { finish(nil) }

  private func failed() {
    finish(FlutterError(code: "unavailable", message: nil, details: nil))
  }

  private func finish(_ value: Any?) {
    guard let result = completion else { return }
    completion = nil
    view.isHidden = true
    let session = self.session
    queue.async { session.stopRunning() }
    willMove(toParent: nil)
    view.removeFromSuperview()
    removeFromParent()
    result(value)
  }
}
