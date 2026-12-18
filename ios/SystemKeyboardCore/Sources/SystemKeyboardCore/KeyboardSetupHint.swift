import Foundation

/// Display only. The shared group cannot grant consent or authorize a window.
public enum KeyboardSetupHint {
    private static let key = "keyboard.showSetupHint"

    public static func publish(configured: Bool, to defaults: UserDefaults) {
        defaults.set(!configured, forKey: key)
    }

    public static func needsSetup(in defaults: UserDefaults?) -> Bool {
        defaults?.bool(forKey: key) == true
    }
}
