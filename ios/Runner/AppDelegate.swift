import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "LayergramNavigationMaterial")
    registrar?.register(NavigationMaterialFactory(), withId: "layergram/navigation-material")
  }
}

// Only the material is native. Flutter owns the controls, focus and semantics.
private final class NavigationMaterialFactory: NSObject, FlutterPlatformViewFactory {
  func createArgsCodec() -> FlutterMessageCodec & NSObjectProtocol {
    FlutterStandardMessageCodec.sharedInstance()
  }

  func create(
    withFrame frame: CGRect, viewIdentifier viewId: Int64, arguments args: Any?
  ) -> FlutterPlatformView {
    NavigationMaterial(frame: frame, dark: args as? Bool ?? false)
  }
}

private final class NavigationMaterial: NSObject, FlutterPlatformView {
  private let surface: UIVisualEffectView

  private static func material() -> UIVisualEffect {
    if UIAccessibility.isReduceTransparencyEnabled || UIAccessibility.isDarkerSystemColorsEnabled {
      return UIBlurEffect(style: .systemThickMaterial)
    }
    #if compiler(>=6.2)
    if #available(iOS 26.0, *) {
      return UIGlassEffect(style: .regular)
    } else {
      return UIBlurEffect(style: .systemMaterial)
    }
    #else
    return UIBlurEffect(style: .systemMaterial)
    #endif
  }

  init(frame: CGRect, dark: Bool) {
    surface = UIVisualEffectView(effect: Self.material())
    super.init()
    for name in [UIApplication.didBecomeActiveNotification,
                 UIAccessibility.reduceTransparencyStatusDidChangeNotification,
                 UIAccessibility.darkerSystemColorsStatusDidChangeNotification] {
      NotificationCenter.default.addObserver(self, selector: #selector(refreshMaterial),
                                             name: name, object: nil)
    }
    surface.frame = frame
    surface.overrideUserInterfaceStyle = dark ? .dark : .light
    surface.isUserInteractionEnabled = false
    surface.accessibilityElementsHidden = true
    surface.layer.cornerCurve = .continuous
    surface.layer.cornerRadius = 30
    surface.clipsToBounds = true
  }

  @objc private func refreshMaterial() {
    // Re-evaluate the system material after returning from Settings. Do not
    // force the clear variant over a user's stronger tint or contrast choice.
    surface.effect = Self.material()
  }

  deinit { NotificationCenter.default.removeObserver(self) }

  func view() -> UIView { surface }
}
