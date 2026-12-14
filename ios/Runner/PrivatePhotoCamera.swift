import AVFoundation
import Flutter
import UIKit

/// A child of the protected chat view, never a separate camera window.
final class PrivatePhotoCamera: UIViewController, AVCapturePhotoCaptureDelegate, AVCaptureVideoDataOutputSampleBufferDelegate {
  private let session = AVCaptureSession()
  private let output = AVCapturePhotoOutput()
  private let queue = DispatchQueue(label: "app.layergram.photo")
  private lazy var preview = AVCaptureVideoPreviewLayer(session: session)
  private let shutter = UIButton(type: .system)
  private let flip = UIButton(type: .system)
  private var frameProbe: AVCaptureVideoDataOutput?
  private var canSwitch = false
  private var completion: FlutterResult?
  private let controls = UIStackView()

  func open(in host: UIViewController, label: String, switchLabel: String, result: @escaping FlutterResult) {
    completion = result
    host.view.endEditing(true)
    host.addChild(self)
    view.frame = host.view.bounds
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    host.view.addSubview(view)
    didMove(toParent: host)
    flip.accessibilityLabel = switchLabel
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
    controls.addArrangedSubview(close)
    controls.addArrangedSubview(shutter)
    flip.isHidden = true
    flip.setImage(UIImage(systemName: "camera.rotate.fill"), for: .normal)
    flip.addTarget(self, action: #selector(switchCamera), for: .touchUpInside)
    controls.addArrangedSubview(flip)
    controls.alignment = .center
    controls.distribution = .fillEqually
    controls.spacing = 12
    shutter.titleLabel?.numberOfLines = 2
    shutter.titleLabel?.textAlignment = .center
    shutter.configuration = .filled()
    view.addSubview(controls)
  }

  private func start() {
    let session = self.session
    let output = self.output
    queue.async { [weak self] in
      guard let self else { return }
      let back = self.device(.back)
      let front = self.device(.front)
      self.canSwitch = back != nil && front != nil
      guard let camera = back ?? front ?? AVCaptureDevice.default(for: .video),
            let input = try? AVCaptureDeviceInput(device: camera),
            session.canAddInput(input) else {
        DispatchQueue.main.async { self.failed() }
        return
      }
      session.addInput(input)
      if session.canSetSessionPreset(.hd1280x720) { session.sessionPreset = .hd1280x720 }
      guard session.canAddOutput(output) else {
        DispatchQueue.main.async { self.failed() }
        return
      }
      session.addOutput(output)
      self.waitForFrame()
      session.startRunning()
      if !session.isRunning { DispatchQueue.main.async { self.failed() } }
    }
  }

  private func device(_ position: AVCaptureDevice.Position) -> AVCaptureDevice? {
    AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: position)
  }

  @objc private func switchCamera() {
    guard completion != nil, shutter.isEnabled, flip.isEnabled else { return }
    shutter.isEnabled = false
    flip.isEnabled = false
    queue.async { [weak self] in
      guard let self, let current = self.session.inputs.first as? AVCaptureDeviceInput else { return }
      let position: AVCaptureDevice.Position = current.device.position == .front ? .back : .front
      self.session.beginConfiguration()
      defer { self.session.commitConfiguration() }
      if self.session.canSetSessionPreset(.photo) { self.session.sessionPreset = .photo }
      if let camera = self.device(position), let next = try? AVCaptureDeviceInput(device: camera) {
        self.session.removeInput(current)
        if self.session.canAddInput(next) {
          self.session.addInput(next)
        } else if self.session.canAddInput(current) {
          self.session.addInput(current)
          self.canSwitch = false
        } else {
          DispatchQueue.main.async { self.failed() }
          return
        }
      } else {
        self.canSwitch = false
      }
      if self.session.canSetSessionPreset(.hd1280x720) { self.session.sessionPreset = .hd1280x720 }
      self.waitForFrame()
    }
  }

  // A separate output for each input prevents stale callbacks enabling capture.
  private func waitForFrame() {
    if let previous = frameProbe { session.removeOutput(previous) }
    let probe = AVCaptureVideoDataOutput()
    probe.alwaysDiscardsLateVideoFrames = true
    guard session.canAddOutput(probe) else {
      DispatchQueue.main.async { self.failed() }
      return
    }
    frameProbe = probe
    session.addOutput(probe)
    probe.setSampleBufferDelegate(self, queue: queue)
    queue.asyncAfter(deadline: .now() + 30) { [weak self, weak probe] in
      guard let self, let probe, self.frameProbe === probe, probe.sampleBufferDelegate != nil else { return }
      DispatchQueue.main.async { self.failed() }
    }
  }

  func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
                     from connection: AVCaptureConnection) {
    guard let probe = frameProbe, output === probe, probe.sampleBufferDelegate != nil else { return }
    probe.setSampleBufferDelegate(nil, queue: nil)
    let available = canSwitch
    DispatchQueue.main.async { [weak self] in
      guard let self, self.completion != nil else { return }
      self.flip.isHidden = !available
      self.flip.isEnabled = available
      self.shutter.isEnabled = true
      self.view.setNeedsLayout()
    }
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    let safe = view.safeAreaLayoutGuide.layoutFrame
    let side = safe.width >= 460 && safe.width > safe.height
    controls.axis = side ? .vertical : .horizontal
    let strip = safe.divided(atDistance: side ? 120 : 76, from: side ? .maxXEdge : .maxYEdge)
    controls.frame = strip.slice.insetBy(dx: 8, dy: 8)
    CATransaction.begin()
    CATransaction.setDisableActions(true)
    preview.frame = strip.remainder
    CATransaction.commit()
    guard shutter.isEnabled else { return }
    let orientation = view.window?.windowScene?.interfaceOrientation ?? .portrait
    let rotation = AVCaptureVideoOrientation(rawValue: orientation.rawValue) ?? .portrait
    preview.connection?.videoOrientation = rotation
    output.connection(with: .video)?.videoOrientation = rotation
  }

  @objc private func capture() {
    guard shutter.isEnabled, completion != nil else { return }
    shutter.isEnabled = false
    flip.isEnabled = false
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
    queue.async {
      self.frameProbe?.setSampleBufferDelegate(nil, queue: nil)
      session.stopRunning()
    }
    willMove(toParent: nil)
    view.removeFromSuperview()
    removeFromParent()
    result(value)
  }
}
