import Flutter
import UIKit

private final class SecureContentTextField: UITextField {
  override var canBecomeFirstResponder: Bool {
    false
  }

  override func caretRect(for position: UITextPosition) -> CGRect {
    .zero
  }

  override func selectionRects(for range: UITextRange) -> [UITextSelectionRect] {
    []
  }

  override func canPerformAction(_ action: Selector, withSender sender: Any?) -> Bool {
    false
  }
}

final class ScreenPrivacyShield {
  private final class ProtectedContentState {
    let view: UIView
    let isHidden: Bool
    let isUserInteractionEnabled: Bool
    let accessibilityElementsHidden: Bool

    init(view: UIView) {
      self.view = view
      isHidden = view.isHidden
      isUserInteractionEnabled = view.isUserInteractionEnabled
      accessibilityElementsHidden = view.accessibilityElementsHidden
    }

    func restore() {
      view.isHidden = isHidden
      view.isUserInteractionEnabled = isUserInteractionEnabled
      view.accessibilityElementsHidden = accessibilityElementsHidden
    }
  }

  private var protectedContentState: ProtectedContentState?
  private weak var protectedWindow: UIWindow?
  private(set) var shieldView: UIView?

  static func shouldBeVisible(
    protectionEnabled: Bool,
    isCaptured: Bool,
    isForegroundActive: Bool
  ) -> Bool {
    protectionEnabled && (isCaptured || !isForegroundActive)
  }

  func setVisible(_ visible: Bool, in window: UIWindow) {
    guard visible else {
      hideAndRestoreContent()
      return
    }

    let rootView = window.rootViewController?.view
    let hasChangedWindow = protectedWindow !== window
    let hasChangedRootView = protectedContentState?.view !== rootView
    if hasChangedWindow || hasChangedRootView {
      hideAndRestoreContent()
    }

    protectedWindow = window
    if let rootView, protectedContentState == nil {
      protectedContentState = ProtectedContentState(view: rootView)
      rootView.isHidden = true
      rootView.isUserInteractionEnabled = false
      rootView.accessibilityElementsHidden = true
    }

    let shield = makeShieldView(for: window)
    if shield.superview !== window {
      shield.removeFromSuperview()
      window.addSubview(shield)
    }
    window.bringSubviewToFront(shield)
    shield.isHidden = false
  }

  func clear() {
    hideAndRestoreContent()
  }

  private func hideAndRestoreContent() {
    protectedContentState?.restore()
    protectedContentState = nil
    protectedWindow = nil
    shieldView?.isHidden = true
    shieldView?.removeFromSuperview()
  }

  private func makeShieldView(for window: UIWindow) -> UIView {
    if let shieldView {
      shieldView.frame = window.bounds
      return shieldView
    }

    let view = UIView(frame: window.bounds)
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.backgroundColor = .black
    view.isOpaque = true
    view.isUserInteractionEnabled = true
    view.isAccessibilityElement = true
    view.accessibilityLabel = "Layergram"
    view.accessibilityViewIsModal = true
    shieldView = view
    return view
  }
}

/// Keep both protection modes, platform views and the camera on the same
/// side of an active iPhone Duo division. The root shield still fills the scene.
private final class SceneViewport: UIView {
  let panel = UIView()
  private var right: NSLayoutConstraint!
  private var bottom: NSLayoutConstraint!

  override init(frame: CGRect) {
    super.init(frame: frame)
    backgroundColor = .systemBackground
    panel.translatesAutoresizingMaskIntoConstraints = false
    addSubview(panel)
    right = panel.rightAnchor.constraint(equalTo: rightAnchor)
    bottom = panel.bottomAnchor.constraint(equalTo: bottomAnchor)
    NSLayoutConstraint.activate([
      panel.leftAnchor.constraint(equalTo: leftAnchor),
      panel.topAnchor.constraint(equalTo: topAnchor), right, bottom
    ])
  }

  required init?(coder: NSCoder) { nil }

  override func updateConstraints() {
    var trailing: CGFloat = 0
    var lower: CGFloat = 0
    // UIKit tracks this read and invalidates constraints on posture changes
    // even if the outer bounds of the scene do not change.
    #if compiler(>=6.4.1)
    if #available(iOS 27.1, *), let fold = reservedRegions(kind: .division).first?.frame {
      if fold.height > fold.width && fold.minX > 0 && fold.minX < bounds.width {
        trailing = fold.minX - bounds.width
      } else if fold.width > fold.height && fold.minY > 0 && fold.minY < bounds.height {
        lower = fold.minY - bounds.height
      }
    }
    #endif
    if right.constant != trailing { right.constant = trailing }
    if bottom.constant != lower { bottom.constant = lower }
    super.updateConstraints()
  }

  override var bounds: CGRect {
    didSet { if oldValue.size != bounds.size { setNeedsUpdateConstraints() } }
  }
}

private final class ScreenProtectedHostingViewController: UIViewController {
  let contentViewController: UIViewController

  private let plainHostView = UIView()
  private let secureTextField = SecureContentTextField()
  private weak var secureHostView: UIView?
  private var protectionEnabled: Bool

  init(contentViewController: UIViewController, protectionEnabled: Bool) {
    self.contentViewController = contentViewController
    self.protectionEnabled = protectionEnabled
    super.init(nibName: nil, bundle: nil)
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) {
    nil
  }

  private let viewport = SceneViewport(frame: .zero)

  var onScreenChange: (() -> Void)?
  private weak var lastScreen: UIScreen?

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    guard let screen = view.window?.windowScene?.screen, screen !== lastScreen else { return }
    lastScreen = screen
    onScreenChange?()
  }

  override func loadView() {
    view = viewport
  }

  override func viewDidLoad() {
    super.viewDidLoad()

    let panel = viewport.panel

    plainHostView.translatesAutoresizingMaskIntoConstraints = false
    panel.addSubview(plainHostView)
    NSLayoutConstraint.activate([
      plainHostView.leadingAnchor.constraint(equalTo: panel.leadingAnchor),
      plainHostView.trailingAnchor.constraint(equalTo: panel.trailingAnchor),
      plainHostView.topAnchor.constraint(equalTo: panel.topAnchor),
      plainHostView.bottomAnchor.constraint(equalTo: panel.bottomAnchor),
    ])

    secureTextField.translatesAutoresizingMaskIntoConstraints = false
    secureTextField.isSecureTextEntry = true
    secureTextField.borderStyle = .none
    secureTextField.backgroundColor = .clear
    secureTextField.textColor = .clear
    secureTextField.tintColor = .clear
    secureTextField.text = " "
    panel.addSubview(secureTextField)
    NSLayoutConstraint.activate([
      secureTextField.leadingAnchor.constraint(equalTo: panel.leadingAnchor),
      secureTextField.trailingAnchor.constraint(equalTo: panel.trailingAnchor),
      secureTextField.topAnchor.constraint(equalTo: panel.topAnchor),
      secureTextField.bottomAnchor.constraint(equalTo: panel.bottomAnchor),
    ])

    view.layoutIfNeeded()
    secureHostView = findSecureHostView(in: secureTextField) ?? secureTextField
    secureHostView?.isUserInteractionEnabled = true

    addChild(contentViewController)
    attachContentView(to: plainHostView)
    contentViewController.didMove(toParent: self)
    applyProtectionEnabled()
  }

  func setProtectionEnabled(_ enabled: Bool) {
    protectionEnabled = enabled
    guard isViewLoaded else { return }
    applyProtectionEnabled()
  }

  private func applyProtectionEnabled() {
    let useSecureHost = protectionEnabled && secureHostView != nil
    plainHostView.isHidden = useSecureHost
    secureTextField.isHidden = !useSecureHost

    if useSecureHost, let secureHostView {
      attachContentView(to: secureHostView)
    } else {
      attachContentView(to: plainHostView)
    }
  }

  private func attachContentView(to hostView: UIView) {
    let contentView = contentViewController.view!
    guard contentView.superview !== hostView else { return }

    contentView.removeFromSuperview()
    hostView.addSubview(contentView)
    contentView.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
      contentView.leadingAnchor.constraint(equalTo: hostView.leadingAnchor),
      contentView.trailingAnchor.constraint(equalTo: hostView.trailingAnchor),
      contentView.topAnchor.constraint(equalTo: hostView.topAnchor),
      contentView.bottomAnchor.constraint(equalTo: hostView.bottomAnchor),
    ])
  }

  private func findSecureHostView(in rootView: UIView) -> UIView? {
    for subview in rootView.subviews {
      let className = NSStringFromClass(type(of: subview))
      if className.contains("LayoutCanvasView") || className.contains("CanvasView") {
        return subview
      }

      if let nested = findSecureHostView(in: subview) {
        return nested
      }
    }

    return nil
  }
}

private struct PendingSharedItem: Decodable {
  let path: String
  let type: String
}

class SceneDelegate: FlutterSceneDelegate {

  private static let channelName = "layergram/screen_protection"
  private static let qrBrightnessChannelName = "layergram/screen_brightness"
  private static let qrBrightnessFloor: CGFloat = 0.60
  private static let defaultsKey = "screen_protection_enabled"
  private static let keyboardProtectionKey = "keyboard_screen_protection_enabled"
  private static let sharingChannelName = "layergram/sharing"
  private static let shareDefaultsKey = "ShareKey"
  private static let shareMessageDefaultsKey = "ShareMessageKey"
  private static let appGroupIdInfoKey = "AppGroupId"

  private var protectionEnabled: Bool = true
  private let screenPrivacyShield = ScreenPrivacyShield()
  private weak var flutterViewController: FlutterViewController?
  private var protectedRootViewController: ScreenProtectedHostingViewController?
  private var qrBrightnessRequested = false
  private weak var brightnessScreen: UIScreen?
  private var previousScreenBrightness: CGFloat?
  private weak var photoCamera: PrivatePhotoCamera?
  private var systemKeyboardHost: SystemKeyboardHost?

  override func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    super.scene(scene, willConnectTo: session, options: connectionOptions)

    UserDefaults.standard.synchronize()

    protectionEnabled = (UserDefaults.standard.object(forKey: Self.defaultsKey) as? Bool) ?? true
    syncKeyboardScreenProtectionPreference()

    installProtectedRootViewControllerIfNeeded()
    UserDefaults.standard.synchronize()
    setupMethodChannel()
    setupQrBrightnessChannel()
    setupSharingChannel()
    if let controller = flutterViewController {
      systemKeyboardHost = SystemKeyboardHost(messenger: controller.binaryMessenger)
    }
    setupCaptureObservers()
    updatePrivacyShieldForCurrentState()
  }

  override func sceneWillResignActive(_ scene: UIScene) {
    UserDefaults.standard.synchronize()
    systemKeyboardHost?.willResignActive()
    restorePreviousScreenBrightness(clearRequest: false)
    super.sceneWillResignActive(scene)
    showPrivacyShieldIfNeeded()
  }

  override func sceneDidBecomeActive(_ scene: UIScene) {
    UserDefaults.standard.synchronize()
    systemKeyboardHost?.didBecomeActive()
    super.sceneDidBecomeActive(scene)
    if qrBrightnessRequested {
      applyQrScreenBrightness()
    }
    updatePrivacyShieldForCurrentState()
  }

  override func sceneDidEnterBackground(_ scene: UIScene) {
    photoCamera?.cancel()
    // Hive compaction may replace the file after the initial open.
    try? Self.excludeDatabaseFromBackup()
    super.sceneDidEnterBackground(scene)
  }

  override func sceneDidDisconnect(_ scene: UIScene) {
    photoCamera?.cancel()
    systemKeyboardHost?.disconnect()
    systemKeyboardHost = nil
    restorePreviousScreenBrightness(clearRequest: true)
    screenPrivacyShield.clear()
    super.sceneDidDisconnect(scene)
  }

  override func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
    super.scene(scene, openURLContexts: URLContexts)
    imageChannel?.invokeMethod("available", arguments: nil)
  }

  private func installProtectedRootViewControllerIfNeeded() {
    guard let window = window else { return }

    if let protectedRootViewController = window.rootViewController as? ScreenProtectedHostingViewController {
      self.protectedRootViewController = protectedRootViewController
      flutterViewController = protectedRootViewController.contentViewController as? FlutterViewController
      protectedRootViewController.setProtectionEnabled(protectionEnabled)
      return
    }

    guard let flutterViewController = window.rootViewController as? FlutterViewController else {
      return
    }

    self.flutterViewController = flutterViewController
    let protectedRootViewController = ScreenProtectedHostingViewController(
      contentViewController: flutterViewController,
      protectionEnabled: protectionEnabled
    )
    self.protectedRootViewController = protectedRootViewController
    protectedRootViewController.onScreenChange = { [weak self] in
      guard let self else { return }
      if self.qrBrightnessRequested && self.window?.windowScene?.activationState == .foregroundActive {
        self.applyQrScreenBrightness()
      }
      self.updatePrivacyShieldForCurrentState()
    }
    window.rootViewController = protectedRootViewController
    window.makeKeyAndVisible()
  }

  private static func excludeDatabaseFromBackup() throws {
    let manager = FileManager.default
    let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                    appropriateFor: nil, create: false)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    for box in ["layergram_identities", "layergram_messages", "layergram_chat_meta"] {
      for suffix in ["hive", "hivec", "lock"] {
        var url = documents.appendingPathComponent("\(box).\(suffix)")
        guard manager.fileExists(atPath: url.path) else { continue }
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard info.isRegularFile == true, info.isSymbolicLink != true else {
          throw CocoaError(.fileReadNoPermission)
        }
        try url.setResourceValues(values)
      }
    }
  }

  private func setupMethodChannel() {
    guard let controller = flutterViewController else {
      return
    }

    let storage = FlutterMethodChannel(
      name: "layergram/local_storage", binaryMessenger: controller.binaryMessenger)
    storage.setMethodCallHandler { call, result in
      guard call.method == "excludeFromBackup" else {
        result(FlutterMethodNotImplemented)
        return
      }
      do {
        try Self.excludeDatabaseFromBackup()
        result(nil)
      } catch {
        result(FlutterError(code: "storage_protection", message: nil, details: nil))
      }
    }

    let photos = FlutterMethodChannel(
      name: "layergram/private_photo", binaryMessenger: controller.binaryMessenger)
    photos.setMethodCallHandler { [weak self, weak controller] call, result in
      if call.method == "cancel" {
        self?.photoCamera?.cancel()
        result(nil)
        return
      }
      guard call.method == "capture" else { result(FlutterMethodNotImplemented); return }
      guard let self, let controller, self.photoCamera == nil,
            let host = self.protectedRootViewController,
            host.contentViewController === controller, controller.view.window != nil else {
        result(FlutterError(code: "unavailable", message: nil, details: nil))
        return
      }
      let camera = PrivatePhotoCamera()
      self.photoCamera = camera
      let options = call.arguments as? [String: Any]
      camera.open(in: controller, label: options?["label"] as? String ?? "Take photo",
                  switchLabel: options?["switchLabel"] as? String ?? "Switch camera",
                  closeLabel: options?["closeLabel"] as? String ?? "Close",
                  scan: options?["scan"] as? Bool ?? false, result: result)
    }

    let channel = FlutterMethodChannel(
      name: Self.channelName,
      binaryMessenger: controller.binaryMessenger
    )

    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      switch call.method {
      case "setEnabled":
        let enabled = call.arguments as? Bool ?? false
        self.setProtectionEnabled(enabled)
        result(nil)
      case "isSupported":
        // iOS support is partial: we can't hard-block screenshots, but we can shield.
        result(true)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func setupQrBrightnessChannel() {
    guard let controller = flutterViewController else {
      return
    }

    let channel = FlutterMethodChannel(
      name: Self.qrBrightnessChannelName,
      binaryMessenger: controller.binaryMessenger
    )

    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      switch call.method {
      case "setQrDisplayActive":
        self.setQrDisplayActive(call.arguments as? Bool ?? false)
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private var imageChannel: FlutterMethodChannel?

  private func setupImageChannel(_ controller: FlutterViewController) {
    let channel = FlutterMethodChannel(name: "layergram/images",
                                       binaryMessenger: controller.binaryMessenger)
    imageChannel = channel
    channel.setMethodCallHandler { call, result in
      let limit = 16 * 1024 * 1024
      switch call.method {
      case "copy":
        guard let bytes = call.arguments as? FlutterStandardTypedData,
              bytes.data.count <= limit else { result(false); return }
        UIPasteboard.general.setItems([["public.png": bytes.data]], options: [.localOnly: true])
        result(true)
      case "paste":
        let board = UIPasteboard.general
        guard board.hasImages else { result(nil); return }
        let bytes = board.data(forPasteboardType: "public.png")
          ?? board.data(forPasteboardType: "public.jpeg") ?? board.image?.pngData() ?? Data()
        result(FlutterStandardTypedData(bytes: bytes.count <= limit ? bytes : Data()))
      case "take":
        guard let group = Bundle.main.object(forInfoDictionaryKey: Self.appGroupIdInfoKey) as? String,
              let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { result(nil); return }
        let file = container.appendingPathComponent("Library/Caches/layergram-incoming")
        guard FileManager.default.fileExists(atPath: file.path) else { result(nil); return }
        do {
          let handle = try FileHandle(forReadingFrom: file)
          defer { try? handle.close() }
          let data = try handle.read(upToCount: limit + 1) ?? Data()
          try FileManager.default.removeItem(at: file)
          result(FlutterStandardTypedData(bytes: data.count <= limit ? data : Data()))
        } catch {
          result(FlutterError(code: "read", message: nil, details: nil))
        }
      default: result(FlutterMethodNotImplemented)
      }
    }
  }

  private func setupSharingChannel() {
    guard let controller = flutterViewController else {
      return
    }

    setupImageChannel(controller)
    let channel = FlutterMethodChannel(
      name: Self.sharingChannelName,
      binaryMessenger: controller.binaryMessenger
    )

    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      switch call.method {
      case "consumePendingText":
        result(self.consumePendingSharedText())
      case "clearPendingShare":
        self.clearPendingShare()
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func setupCaptureObservers() {
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(onCapturedDidChange),
      name: UIScreen.capturedDidChangeNotification,
      object: nil
    )
  }

  private func consumePendingSharedText() -> String? {
    guard let userDefaults = sharedUserDefaults() else {
      return nil
    }

    let text = pendingSharedText(from: userDefaults)
    clearPendingShare(in: userDefaults)
    return text
  }

  private func clearPendingShare() {
    guard let userDefaults = sharedUserDefaults() else {
      return
    }

    clearPendingShare(in: userDefaults)
  }

  private func pendingSharedText(from userDefaults: UserDefaults) -> String? {
    if let message = userDefaults.string(forKey: Self.shareMessageDefaultsKey) {
      let normalized = message.trimmingCharacters(in: .whitespacesAndNewlines)
      if !normalized.isEmpty && !isShareRedirectMarker(normalized) {
        return normalized
      }
    }

    if let data = userDefaults.data(forKey: Self.shareDefaultsKey),
       let items = try? JSONDecoder().decode([PendingSharedItem].self, from: data) {
      for preferredType in ["text", "url"] {
        for item in items where item.type == preferredType {
          let normalized = item.path.trimmingCharacters(in: .whitespacesAndNewlines)
          if !normalized.isEmpty && !isShareRedirectMarker(normalized) {
            return normalized
          }
        }
      }
    }

    return nil
  }

  private func isShareRedirectMarker(_ text: String) -> Bool {
    let normalized = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return normalized.hasPrefix("sharemedia-") && normalized.hasSuffix(":share")
  }

  private func clearPendingShare(in userDefaults: UserDefaults) {
    userDefaults.removeObject(forKey: Self.shareDefaultsKey)
    userDefaults.removeObject(forKey: Self.shareMessageDefaultsKey)
    userDefaults.synchronize()
  }

  private func sharedUserDefaults() -> UserDefaults? {
    let customGroupId = Bundle.main.object(forInfoDictionaryKey: Self.appGroupIdInfoKey) as? String

    if let customGroupId {
      return UserDefaults(suiteName: customGroupId)
    }

    guard let bundleIdentifier = Bundle.main.bundleIdentifier else {
      return nil
    }

    return UserDefaults(suiteName: "group.\(bundleIdentifier)")
  }

  private func setProtectionEnabled(_ enabled: Bool) {
    protectionEnabled = enabled
    UserDefaults.standard.set(enabled, forKey: Self.defaultsKey)
    syncKeyboardScreenProtectionPreference()
    protectedRootViewController?.setProtectionEnabled(enabled)
    updatePrivacyShieldForCurrentState()
  }

  private func syncKeyboardScreenProtectionPreference() {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "KeyboardAppGroupId") as? String,
          !group.isEmpty,
          let defaults = UserDefaults(suiteName: group) else { return }
    defaults.set(protectionEnabled, forKey: Self.keyboardProtectionKey)
    defaults.synchronize()
  }

  private func setQrDisplayActive(_ active: Bool) {
    if active {
      guard !qrBrightnessRequested else { return }
      qrBrightnessRequested = true
      applyQrScreenBrightness()
    } else {
      restorePreviousScreenBrightness(clearRequest: true)
    }
  }

  private func applyQrScreenBrightness() {
    guard let screen = window?.windowScene?.screen else { return }
    if brightnessScreen !== screen {
      restorePreviousScreenBrightness(clearRequest: false)
      brightnessScreen = screen
      previousScreenBrightness = screen.brightness
    }
    screen.brightness = max(previousScreenBrightness ?? screen.brightness, Self.qrBrightnessFloor)
  }

  private func restorePreviousScreenBrightness(clearRequest: Bool) {
    if let previousScreenBrightness {
      brightnessScreen?.brightness = previousScreenBrightness
    }

    if clearRequest {
      qrBrightnessRequested = false
      previousScreenBrightness = nil
      brightnessScreen = nil
    }
  }

  @objc private func onCapturedDidChange() {
    updatePrivacyShieldForCurrentState()
  }

  private func showPrivacyShieldIfNeeded() {
    guard protectionEnabled else { return }
    showPrivacyShield()
  }

  private func updatePrivacyShieldForCurrentState() {
    guard protectionEnabled else {
      hidePrivacyShield()
      return
    }

    let isCaptured = window?.windowScene?.screen.isCaptured ?? true
    let isForegroundActive = window?.windowScene?.activationState == .foregroundActive
    if ScreenPrivacyShield.shouldBeVisible(
      protectionEnabled: protectionEnabled,
      isCaptured: isCaptured,
      isForegroundActive: isForegroundActive
    ) {
      showPrivacyShield()
    } else {
      hidePrivacyShield()
    }
  }

  private func showPrivacyShield() {
    guard let window else { return }
    screenPrivacyShield.setVisible(true, in: window)
  }

  private func hidePrivacyShield() {
    guard let window else {
      screenPrivacyShield.clear()
      return
    }
    screenPrivacyShield.setVisible(false, in: window)
  }

}
