import CryptoKit
import Foundation
import Security

/// The certificate authority of this Mac. It vouches for the sites that the proxy opens, and only for whoever chose to trust it.
nonisolated struct Authority: Sendable {
    let key: P256.Signing.PrivateKey, certificate: Data

    struct Failure: LocalizedError { let errorDescription: String? }

    private static let name = "CometBelt on this Mac"

    init() throws {
        key = P256.Signing.PrivateKey()
        certificate = try Self.make(subject: Self.name, publicKey: key.publicKey, signer: key, days: 730, extensions: [
            DER.rule([2, 5, 29, 19], isCritical: true, DER.list([DER.yes, DER.number([0])])),
            DER.rule([2, 5, 29, 15], isCritical: true, DER.tagged(0x03, Data([1, 0x06]))),
            DER.rule([2, 5, 29, 14], isCritical: false, DER.tagged(0x04, Self.mark(key.publicKey)))
        ])
    }
    private init(key: P256.Signing.PrivateKey, certificate: Data) { (self.key, self.certificate) = (key, certificate) }

    /// A certificate for one site, with a key that lives only in memory.
    func identity(for host: String) throws -> SecIdentity {
        let own = P256.Signing.PrivateKey()
        var address = in_addr(), long = in6_addr()
        let name = inet_pton(AF_INET, host, &address) == 1 ? DER.tagged(0x87, withUnsafeBytes(of: address) { Data($0) })
            : inet_pton(AF_INET6, host, &long) == 1 ? DER.tagged(0x87, withUnsafeBytes(of: long) { Data($0) }) : DER.tagged(0x82, Data(host.utf8))
        let data = try Self.make(subject: String(host.prefix(64)), publicKey: own.publicKey, signer: key, days: 365, extensions: [
            DER.rule([2, 5, 29, 15], isCritical: true, DER.tagged(0x03, Data([7, 0x80]))),
            DER.rule([2, 5, 29, 37], isCritical: false, DER.list([DER.name([1, 3, 6, 1, 5, 5, 7, 3, 1])])),
            DER.rule([2, 5, 29, 35], isCritical: false, DER.list([DER.tagged(0x80, Self.mark(key.publicKey))])),
            DER.rule([2, 5, 29, 17], isCritical: false, DER.list([name]))
        ])
        let kind = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as CFDictionary
        guard let certificate = SecCertificateCreateWithData(nil, data as CFData), let secret = SecKeyCreateWithData(own.x963Representation as CFData, kind, nil),
              let identity = SecIdentityCreate(nil, certificate, secret) else { throw Failure(errorDescription: "A certificate for \(host) could not be made") }
        return identity
    }

    private static func mark(_ key: P256.Signing.PublicKey) -> Data { Data(Insecure.SHA1.hash(data: key.x963Representation)) }

    private static func make(subject: String, publicKey: P256.Signing.PublicKey, signer: P256.Signing.PrivateKey, days: Double, extensions: [Data]) throws -> Data {
        func named(_ text: String) -> Data { DER.list([DER.tagged(0x31, DER.list([DER.name([2, 5, 4, 3]), DER.tagged(0x0C, Data(text.utf8))]))]) }
        let method = DER.list([DER.name([1, 2, 840, 10045, 4, 3, 2])]), serial = [UInt8](SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) })
        let body = DER.list([
            DER.tagged(0xA0, DER.number([2])), DER.number([serial[0] & 0x3F | 0x40] + serial.dropFirst()), method, named(name),
            DER.list([DER.date(Date().addingTimeInterval(-86400)), DER.date(Date().addingTimeInterval(days * 86400))]), named(subject),
            DER.list([DER.list([DER.name([1, 2, 840, 10045, 2, 1]), DER.name([1, 2, 840, 10045, 3, 1, 7])]), DER.tagged(0x03, Data([0]) + publicKey.x963Representation)]),
            DER.tagged(0xA3, DER.list(extensions))
        ])
        return DER.list([body, method, DER.tagged(0x03, Data([0]) + (try signer.signature(for: body).derRepresentation))])
    }

    // MARK: Keychain

    private static var place: [CFString: Any] { [kSecClass: kSecClassGenericPassword, kSecAttrService: "CometBelt", kSecAttrAccount: "Certificate authority"] }

    /// The one kept in the keychain, or a new one the first time and once it gets old.
    static func kept() throws -> Authority {
        var found: CFTypeRef?
        let status = SecItemCopyMatching(place.merging([kSecReturnData: true]) { $1 } as CFDictionary, &found)
        if status == errSecSuccess, let data = found as? Data, data.count > 32, let key = try? P256.Signing.PrivateKey(rawRepresentation: data.prefix(32)) {
            let old = Authority(key: key, certificate: Data(data.dropFirst(32)))
            if old.isCurrent { return old }
            SecItemDelete(place as CFDictionary)
        } else if status != errSecItemNotFound, status != errSecSuccess {
            throw Failure(errorDescription: "The keychain did not open: \(SecCopyErrorMessageString(status, nil) as String? ?? "\(status)")")
        }
        let new = try Authority(), data = new.key.rawRepresentation + new.certificate
        let added = SecItemAdd(place.merging([kSecValueData: data, kSecAttrLabel: "CometBelt certificate authority"]) { $1 } as CFDictionary, nil)
        guard added == errSecSuccess else { throw Failure(errorDescription: "The keychain did not keep the certificate: \(SecCopyErrorMessageString(added, nil) as String? ?? "\(added)")") }
        return new
    }
    private var isCurrent: Bool {
        guard let certificate = SecCertificateCreateWithData(nil, certificate as CFData), let end = SecCertificateCopyNotValidAfterDate(certificate) as Date? else { return false }
        return end > Date().addingTimeInterval(30 * 86400)
    }
}

/// The few pieces of DER that a certificate needs.
private nonisolated enum DER {
    static let yes = tagged(0x01, Data([0xFF]))

    static func tagged(_ tag: UInt8, _ content: Data) -> Data {
        let count = content.count
        let size: [UInt8] = count < 128 ? [UInt8(count)] : count < 256 ? [0x81, UInt8(count)] : [0x82, UInt8(count >> 8), UInt8(count & 0xFF)]
        return Data([tag] + size) + content
    }
    static func list(_ parts: [Data]) -> Data { tagged(0x30, parts.reduce(Data(), +)) }
    static func number(_ bytes: [UInt8]) -> Data { tagged(0x02, Data(bytes)) }
    static func name(_ parts: [Int]) -> Data {
        var bytes = [UInt8(parts[0] * 40 + parts[1])]
        for part in parts.dropFirst(2) {
            var groups = [UInt8(part & 0x7F)], rest = part >> 7
            while rest > 0 { groups.insert(UInt8(rest & 0x7F) | 0x80, at: 0); rest >>= 7 }
            bytes += groups
        }
        return tagged(0x06, Data(bytes))
    }
    static func date(_ date: Date) -> Data {
        let format = DateFormatter()
        (format.locale, format.timeZone, format.dateFormat) = (Locale(identifier: "en_US_POSIX"), TimeZone(identifier: "UTC"), "yyMMddHHmmss'Z'")
        return tagged(0x17, Data(format.string(from: date).utf8))
    }
    static func rule(_ id: [Int], isCritical: Bool, _ value: Data) -> Data { list([name(id)] + (isCritical ? [yes] : []) + [tagged(0x04, value)]) }
}
