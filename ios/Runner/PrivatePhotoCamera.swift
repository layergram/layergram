import AVFoundation
import Flutter
import UIKit

private final class ShutterButton: UIButton {
  override var isEnabled: Bool {
    didSet { alpha = isEnabled ? 1 : 0.38 }
  }

  override var isHighlighted: Bool {
    didSet {
      transform = isHighlighted ? CGAffineTransform(scaleX: 0.92, y: 0.92) : .identity
    }
  }
}

/// A child of the protected chat view, never a separate camera window.
final class PrivatePhotoCamera: UIViewController, AVCapturePhotoCaptureDelegate, AVCaptureVideoDataOutputSampleBufferDelegate {
  private let session = AVCaptureSession()
  private let output = AVCapturePhotoOutput()
  private let queue = DispatchQueue(label: "app.layergram.photo")
  private lazy var preview = AVCaptureVideoPreviewLayer(session: session)
  private let shutter = ShutterButton(type: .custom)
  private let flip = UIButton(type: .system)
  private var frameProbe: AVCaptureVideoDataOutput?
  private var canSwitch = false
  private var completion: FlutterResult?
  private let controls = UIView()
  private let close = UIButton(type: .system)
  private let guide = CAShapeLayer()
  private let accent = UIColor(red: 72/255, green: 224/255, blue: 238/255, alpha: 1)
  private let rail = UIColor(red: 13/255, green: 23/255, blue: 32/255, alpha: 1)
  private var scan = false

  func open(in host: UIViewController, label: String, switchLabel: String, closeLabel: String, scan: Bool, result: @escaping FlutterResult) {
    self.scan = scan
    completion = result
    host.view.endEditing(true)
    host.addChild(self)
    view.frame = host.view.bounds
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    host.view.addSubview(view)
    didMove(toParent: host)
    close.accessibilityLabel = closeLabel
    flip.accessibilityLabel = switchLabel
    shutter.accessibilityLabel = label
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
    view.addGestureRecognizer(UIPinchGestureRecognizer(target: self, action: #selector(zoom(_:))))
    preview.videoGravity = .resizeAspect
    view.layer.addSublayer(preview)
    if scan {
      guide.fillColor = nil
      guide.strokeColor = accent.cgColor
      guide.lineWidth = 3
      guide.lineCap = .round
      guide.shadowColor = UIColor.black.cgColor
      guide.shadowOffset = .zero
      guide.shadowOpacity = 0.65
      guide.shadowRadius = 2
      view.layer.addSublayer(guide)
    }
    controls.backgroundColor = rail
    let fill: UIColor = scan ? accent : .white
    shutter.layer.cornerRadius = 38
    shutter.layer.borderColor = fill.cgColor
    shutter.layer.borderWidth = 3
    let disc = CALayer()
    disc.frame = CGRect(x: 7, y: 7, width: 62, height: 62)
    disc.cornerRadius = 31
    disc.backgroundColor = fill.cgColor
    shutter.layer.insertSublayer(disc, at: 0)
    if scan {
      shutter.setImage(UIImage(systemName: "viewfinder", withConfiguration:
        UIImage.SymbolConfiguration(pointSize: 23, weight: .semibold)), for: .normal)
      shutter.tintColor = rail
    }
    shutter.isEnabled = false
    shutter.addTarget(self, action: #selector(capture), for: .touchUpInside)
    close.setImage(UIImage(systemName: "xmark"), for: .normal)
    close.addTarget(self, action: #selector(cancel), for: .touchUpInside)
    flip.isHidden = true
    flip.setImage(UIImage(systemName: "camera.rotate"), for: .normal)
    flip.addTarget(self, action: #selector(switchCamera), for: .touchUpInside)
    for button in [close, flip] {
      button.layer.cornerRadius = 24
      button.tintColor = .white
      button.backgroundColor = UIColor(white: 1, alpha: 0.12)
      button.setPreferredSymbolConfiguration(
        UIImage.SymbolConfiguration(pointSize: 19, weight: .medium), forImageIn: .normal)
      controls.addSubview(button)
    }
    controls.addSubview(shutter)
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

  @objc private func zoom(_ gesture: UIPinchGestureRecognizer) {
    guard gesture.state == .began || gesture.state == .changed else { return }
    let factor = gesture.scale
    gesture.scale = 1
    guard gesture.state == .changed, completion != nil, shutter.isEnabled,
          preview.frame.contains(gesture.location(in: view)) else { return }
    guard factor.isFinite, factor > 0, factor != 1 else { return }
    queue.async { [weak self] in
      guard let self, self.session.isRunning,
            let input = self.session.inputs.first as? AVCaptureDeviceInput else { return }
      let camera = input.device
      do {
        try camera.lockForConfiguration()
        defer { camera.unlockForConfiguration() }
        let lower = camera.minAvailableVideoZoomFactor
        let upper = min(camera.maxAvailableVideoZoomFactor, 8)
        guard lower <= upper else { return }
        let next = min(upper, max(lower, camera.videoZoomFactor * factor))
        if next != camera.videoZoomFactor { camera.videoZoomFactor = next }
      } catch {
        // A busy camera can still capture at the previous zoom.
      }
    }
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
    let strip = safe.divided(atDistance: 112, from: side ? .maxXEdge : .maxYEdge)
    controls.frame = strip.slice
    let center = CGPoint(x: controls.bounds.midX, y: controls.bounds.midY)
    let offset = min(116, (side ? center.y : center.x) - 24)
    shutter.bounds.size = CGSize(width: 76, height: 76)
    shutter.center = center
    for button in [close, flip] {
      let delta = button === close ? -offset : offset
      button.bounds.size = CGSize(width: 48, height: 48)
      button.center = CGPoint(x: center.x + (side ? 0 : delta), y: center.y + (side ? delta : 0))
    }
    CATransaction.begin()
    CATransaction.setDisableActions(true)
    preview.frame = strip.remainder
    CATransaction.commit()
    guard shutter.isEnabled else { return }
    let orientation = view.window?.windowScene?.interfaceOrientation ?? .portrait
    let rotation = AVCaptureVideoOrientation(rawValue: orientation.rawValue) ?? .portrait
    preview.connection?.videoOrientation = rotation
    output.connection(with: .video)?.videoOrientation = rotation
    if scan {
      // Draw only above the live video, excluding letterboxing.
      let video = preview.layerRectConverted(fromMetadataOutputRect: CGRect(x: 0, y: 0, width: 1, height: 1))
      let unit = min(video.width, video.height)
      let frame = video.insetBy(dx: unit * 0.075, dy: unit * 0.075)
      let arm = min(36, unit * 0.11)
      let path = UIBezierPath()
      for x: CGFloat in [-1, 1] {
        for y: CGFloat in [-1, 1] {
          let point = CGPoint(x: x > 0 ? frame.minX : frame.maxX, y: y > 0 ? frame.minY : frame.maxY)
          path.move(to: CGPoint(x: point.x, y: point.y + y * arm))
          path.addLine(to: CGPoint(x: point.x, y: point.y + y * arm / 3))
          path.addQuadCurve(to: CGPoint(x: point.x + x * arm / 3, y: point.y), controlPoint: point)
          path.addLine(to: CGPoint(x: point.x + x * arm, y: point.y))
        }
      }
      CATransaction.begin()
      CATransaction.setDisableActions(true)
      guide.frame = preview.frame
      guide.path = path.cgPath
      CATransaction.commit()
    }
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
