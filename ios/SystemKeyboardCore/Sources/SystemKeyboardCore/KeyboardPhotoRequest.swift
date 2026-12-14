import CryptoKit
import Foundation

/// A one-minute UI request, never authorization to capture, encrypt or send.
/// No photo, text, key, name or raw contact identifier crosses the app group.
public enum KeyboardPhotoRequest {
    private static func location(_ group: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)?
            .appendingPathComponent("Library/Caches/layergram-photo-request")
    }

    public static func enqueue(group: String, id: String, fingerprint: String, camera: Bool) -> Bool {
        guard let url = location(group), !id.isEmpty, !fingerprint.isEmpty else { return false }
        let digest = SHA256.hash(data: Data("\(id)\n\(fingerprint)".utf8))
        let request = Request(contact: Data(digest).base64EncodedString(),
                              source: camera ? "camera" : "file", time: .system())
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try JSONEncoder().encode(request).write(to: url, options: [.atomic, .completeFileProtection])
            return true
        } catch {
            clear(group: group)
            return false
        }
    }

    public static func clear(group: String) {
        if let url = location(group) { try? FileManager.default.removeItem(at: url) }
    }

    public static func take(group: String) -> [String: String]? {
        guard let url = location(group) else { return nil }
        return take(at: url, now: .system())
    }

    static func take(at url: URL, now: MailboxClock) -> [String: String]? {
        let claimed = url.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        do {
            try FileManager.default.moveItem(at: url, to: claimed)
            defer { try? FileManager.default.removeItem(at: claimed) }
            guard try claimed.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0 <= 512 else { return nil }
            let request = try JSONDecoder().decode(Request.self, from: Data(contentsOf: claimed))
            guard ["file", "camera"].contains(request.source),
                  Data(base64Encoded: request.contact)?.count == 32,
                  request.epoch >= now.epochMillis - 60_000, request.epoch <= now.epochMillis,
                  request.uptime >= now.monotonicMillis - 60_000,
                  request.uptime <= now.monotonicMillis else { return nil }
            return ["contact": request.contact, "source": request.source]
        } catch { return nil }
    }

    struct Request: Codable {
        let contact: String
        let source: String
        let epoch: Int64
        let uptime: Int64

        init(contact: String, source: String, time: MailboxClock) {
            self.contact = contact
            self.source = source
            epoch = time.epochMillis
            uptime = time.monotonicMillis
        }
    }
}
