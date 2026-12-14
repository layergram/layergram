import XCTest
@testable import SystemKeyboardCore

final class KeyboardPhotoRequestTests: XCTestCase {
    func testOnceOnlyAndExpiry() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let now = MailboxClock.system()
        let binding = Data(repeating: 5, count: 32).base64EncodedString()
        let request = KeyboardPhotoRequest.Request(contact: binding, source: "camera", time: now)
        let bytes = try JSONEncoder().encode(request)
        try bytes.write(to: url)
        XCTAssertEqual(KeyboardPhotoRequest.take(at: url, now: now),
                       ["source": "camera", "contact": binding])
        XCTAssertNil(KeyboardPhotoRequest.take(at: url, now: now))
        try bytes.write(to: url)
        XCTAssertNil(KeyboardPhotoRequest.take(at: url, now: try now.advanced(byMillis: 60_001)))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        try Data(repeating: 42, count: 1024).write(to: url)
        XCTAssertNil(KeyboardPhotoRequest.take(at: url, now: now))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }
}
