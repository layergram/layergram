import Foundation
import XCTest
import SystemKeyboardCore

final class KeyboardSetupHintTests: XCTestCase {
    func testOnlyExplicitlyDisabledHostSuggestsSetup() throws {
        let suite = "keyboard-hint-\(UUID().uuidString)"
        let host = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { host.removePersistentDomain(forName: suite) }
        let keyboard = UserDefaults(suiteName: suite)
        XCTAssertFalse(KeyboardSetupHint.needsSetup(in: nil))
        XCTAssertFalse(KeyboardSetupHint.needsSetup(in: keyboard))
        KeyboardSetupHint.publish(configured: false, to: host)
        XCTAssertTrue(KeyboardSetupHint.needsSetup(in: keyboard))
        KeyboardSetupHint.publish(configured: true, to: host)
        XCTAssertFalse(KeyboardSetupHint.needsSetup(in: keyboard))
    }
}
