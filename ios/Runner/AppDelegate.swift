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

  init(frame: CGRect, dark: Bool) {
    let effect: UIVisualEffect
    #if compiler(>=6.2)
    if #available(iOS 26.0, *) {
      effect = UIGlassEffect(style: .regular)
    } else {
      effect = UIBlurEffect(style: .systemMaterial)
    }
    #else
    effect = UIBlurEffect(style: .systemMaterial)
    #endif
    surface = UIVisualEffectView(effect: effect)
    super.init()
    surface.frame = frame
    surface.overrideUserInterfaceStyle = dark ? .dark : .light
    surface.isUserInteractionEnabled = false
    surface.accessibilityElementsHidden = true
    surface.layer.cornerCurve = .continuous
    surface.layer.cornerRadius = 30
    surface.clipsToBounds = true
  }

  func view() -> UIView { surface }
}
