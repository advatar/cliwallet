#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import Security

struct WalletCLIError: Error, CustomStringConvertible {
    let description: String
}

func fail(_ message: String) -> WalletCLIError {
    WalletCLIError(description: message)
}

struct PublicJWK: Codable {
    var kty: String
    var crv: String
    var x: String
    var y: String
    var kid: String?

    func dictionary(includeKid: Bool = true) -> [String: Any] {
        var out: [String: Any] = [
            "kty": kty,
            "crv": crv,
            "x": x,
            "y": y,
        ]
        if includeKid, let kid {
            out["kid"] = kid
        }
        return out
    }
}

struct WalletConfig: Codable {
    var keyLabel: String
    var keyTag: String
    var holderDID: String
    var publicJwk: PublicJWK
    var createdAt: String
}

struct CredentialRecord: Codable {
    var id: String
    var label: String?
    var installedAt: String
    var issuer: String?
    var subject: String?
    var email: String?
    var types: [String]
    var validUntil: String?
    var format: String
    var ciphertextB64: String
    var plaintextSha256: String
    var holderDID: String?
}

struct CredentialDB: Codable {
    var credentials: [CredentialRecord] = []
}

struct CredentialMetadata {
    var id: String
    var issuer: String?
    var subject: String?
    var email: String?
    var types: [String]
    var validUntil: String?
}

struct CredentialInput {
    var raw: Data
    var format: String
    var metadata: CredentialMetadata
}

struct ParsedArgs {
    var positionals: [String] = []
    var flags: [String: String] = [:]
    var bools: Set<String> = []

    func value(_ name: String, default fallback: String? = nil) -> String? {
        flags[name] ?? fallback
    }

    func has(_ name: String) -> Bool {
        bools.contains(name) || flags[name] != nil
    }
}

final class WalletCLI {
    let fileManager = FileManager.default

    func run() throws {
        var args = Array(CommandLine.arguments.dropFirst())
        if args.isEmpty && !stdinIsTTY() {
            args = ["install"]
        }

        guard let command = args.first else {
            printHelp()
            return
        }
        let parsed = parse(Array(args.dropFirst()))

        switch command {
        case "init":
            try initWallet(parsed)
        case "did":
            try printDID(parsed)
        case "public-jwk":
            try printPublicJWK(parsed)
        case "holder-proof", "proof":
            try holderProof(parsed)
        case "install":
            try install(parsed)
        case "list", "ls":
            try list(parsed)
        case "show":
            try show(parsed)
        case "export":
            try export(parsed)
        case "remove", "rm", "delete":
            try remove(parsed)
        case "help", "--help", "-h":
            printHelp()
        default:
            throw fail("unknown command: \(command)\n\nRun `wallet help`.")
        }
    }

    func initWallet(_ args: ParsedArgs) throws {
        let keyLabel = args.value("key-label", default: "default")!
        let reset = args.has("reset")
        try ensureBaseDirectory()
        let keyTag = Self.keyTag(for: keyLabel)
        if reset {
            try SecureEnclave.deleteKey(tag: keyTag)
        }
        if try SecureEnclave.keyExists(tag: keyTag), !reset {
            let config = try loadOrCreateConfig(keyLabel: keyLabel)
            fputs("wallet already initialized for key-label \(keyLabel)\n", stderr)
            print(config.holderDID)
            return
        }
        let publicJwk = try SecureEnclave.createKey(tag: keyTag)
        let holderDID = try didJWK(publicJwk)
        let config = WalletConfig(
            keyLabel: keyLabel,
            keyTag: keyTag,
            holderDID: holderDID,
            publicJwk: publicJwk,
            createdAt: isoNow()
        )
        try writeJSON(config, to: configURL(keyLabel: keyLabel))
        _ = try loadDB()
        print("created wallet")
        print("holder_did: \(holderDID)")
        print("public_jwk: \(try compactJSON(publicJwk.dictionary()))")
    }

    func printDID(_ args: ParsedArgs) throws {
        let config = try loadConfig(keyLabel: args.value("key-label", default: "default")!)
        print(config.holderDID)
    }

    func printPublicJWK(_ args: ParsedArgs) throws {
        let config = try loadConfig(keyLabel: args.value("key-label", default: "default")!)
        print(try compactJSON(config.publicJwk.dictionary()))
    }

    func holderProof(_ args: ParsedArgs) throws {
        let config = try loadConfig(keyLabel: args.value("key-label", default: "default")!)
        let inputData = FileHandle.standardInput.readDataToEndOfFile()
        guard !inputData.isEmpty else {
            throw fail("holder-proof expects JSON on stdin")
        }
        guard let input = try JSONSerialization.jsonObject(with: inputData) as? [String: Any] else {
            throw fail("holder-proof stdin must be a JSON object")
        }
        let challengeID = try stringField(input, "challenge_id")
        let nonce = try stringField(input, "nonce")
        let email = try stringField(input, "email")
        let aud = try stringField(input, "aud")
        let holderDID = (input["holder_did"] as? String) ?? config.holderDID
        let thumbprint = try jwkThumbprint(config.publicJwk)
        let payload: [String: Any] = [
            "typ": "email-vc-holder-proof-v1",
            "challenge_id": challengeID,
            "nonce": nonce,
            "email": email,
            "holder_did": holderDID,
            "holder_jwk_thumbprint": thumbprint,
            "aud": aud,
            "iat": Int(Date().timeIntervalSince1970),
        ]
        let header: [String: Any] = [
            "alg": "ES256",
            "kid": config.publicJwk.kid ?? thumbprint,
            "typ": "email-vc-holder-proof+jwt",
        ]
        let signingInput = try base64URL(jsonData(header)) + "." + base64URL(jsonData(payload))
        let derSignature = try SecureEnclave.sign(tag: config.keyTag, message: Data(signingInput.utf8))
        let joseSignature = try derECDSASignatureToJOSE(derSignature, partSize: 32)
        print(signingInput + "." + base64URL(joseSignature))
    }

    func install(_ args: ParsedArgs) throws {
        let keyLabel = args.value("key-label", default: "default")!
        _ = try loadConfig(keyLabel: keyLabel)
        let label = args.value("label")
        let inputData = FileHandle.standardInput.readDataToEndOfFile()
        guard !inputData.isEmpty else {
            throw fail("install expects a VC-JWT, VC JSON, issuer response, or EmailVCInstallPackage on stdin")
        }
        let credential = try parseCredentialInput(inputData)
        if !args.has("no-verify") {
            try verifyBeforeInstall(credential, expectedIssuer: args.value("issuer"))
        }
        let ciphertext = try SecureEnclave.encrypt(tag: Self.keyTag(for: keyLabel), plaintext: credential.raw)
        var db = try loadDB()
        let record = CredentialRecord(
            id: credential.metadata.id,
            label: label,
            installedAt: isoNow(),
            issuer: credential.metadata.issuer,
            subject: credential.metadata.subject,
            email: credential.metadata.email,
            types: credential.metadata.types,
            validUntil: credential.metadata.validUntil,
            format: credential.format,
            ciphertextB64: Data(ciphertext).base64EncodedString(),
            plaintextSha256: base64URL(Data(SHA256.hash(data: credential.raw))),
            holderDID: nil
        )
        db.credentials.removeAll { $0.id == record.id }
        db.credentials.append(record)
        try writeJSON(db, to: dbURL())
        print("installed: \(record.id)")
        if let email = record.email {
            print("email: \(email)")
        }
        if let issuer = record.issuer {
            print("issuer: \(issuer)")
        }
    }

    func list(_ args: ParsedArgs) throws {
        let db = try loadDB()
        if db.credentials.isEmpty {
            print("no credentials installed")
            return
        }
        for record in db.credentials.sorted(by: { $0.installedAt < $1.installedAt }) {
            let name = record.label ?? record.email ?? record.types.last ?? "credential"
            let issuer = record.issuer ?? "unknown-issuer"
            let expiry = record.validUntil ?? "no-expiry"
            print("\(shortID(record.id))  \(name)  \(issuer)  expires=\(expiry)")
        }
    }

    func show(_ args: ParsedArgs) throws {
        guard let selector = args.positionals.first else {
            throw fail("show requires a credential id or prefix")
        }
        let record = try resolveRecord(selector)
        print(try prettyJSON(record))
    }

    func export(_ args: ParsedArgs) throws {
        guard let selector = args.positionals.first else {
            throw fail("export requires a credential id or prefix")
        }
        let record = try resolveRecord(selector)
        guard let ciphertext = Data(base64Encoded: record.ciphertextB64) else {
            throw fail("stored ciphertext is not valid base64")
        }
        let plaintext = try SecureEnclave.decrypt(tag: Self.keyTag(for: args.value("key-label", default: "default")!), ciphertext: ciphertext)
        if let out = args.value("out") {
            try plaintext.write(to: URL(fileURLWithPath: out))
        } else {
            FileHandle.standardOutput.write(plaintext)
            if !plaintext.endsWithNewline {
                print("")
            }
        }
    }

    func remove(_ args: ParsedArgs) throws {
        guard let selector = args.positionals.first else {
            throw fail("remove requires a credential id or prefix")
        }
        var db = try loadDB()
        let before = db.credentials.count
        let resolved = try resolveRecord(selector, in: db)
        db.credentials.removeAll { $0.id == resolved.id }
        try writeJSON(db, to: dbURL())
        print("removed: \(resolved.id)")
        assert(db.credentials.count == before - 1)
    }

    func parse(_ args: [String]) -> ParsedArgs {
        var parsed = ParsedArgs()
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg.hasPrefix("--") {
                let nameValue = String(arg.dropFirst(2))
                if let equals = nameValue.firstIndex(of: "=") {
                    let name = String(nameValue[..<equals])
                    let value = String(nameValue[nameValue.index(after: equals)...])
                    parsed.flags[name] = value
                } else if i + 1 < args.count && !args[i + 1].hasPrefix("-") {
                    parsed.flags[nameValue] = args[i + 1]
                    i += 1
                } else {
                    parsed.bools.insert(nameValue)
                }
            } else {
                parsed.positionals.append(arg)
            }
            i += 1
        }
        return parsed
    }

    func printHelp() {
        print("""
wallet — macOS Secure Enclave VC wallet prototype

Usage:
  wallet init [--reset] [--key-label default]
  wallet did [--key-label default]
  wallet public-jwk [--key-label default]
  wallet holder-proof [--key-label default] < proof-context.json
  vmail alice@example.com --issuer http://127.0.0.1:8080 \
    --holder-did "$(wallet did)" \
    --holder-public-jwk "$(wallet public-jwk)" \
    --proof-command "wallet holder-proof" \
    | wallet install --label alice-email
  wallet list
  wallet show <id-or-prefix>
  wallet export <id-or-prefix> [--out file]
  wallet remove <id-or-prefix>

If stdin is piped and no command is supplied, `wallet` behaves like `wallet install`.
""")
    }

    static func keyTag(for label: String) -> String {
        "me.sellstrom.vcwallet.holder.\(label)"
    }

    func baseURL() -> URL {
        fileManager.homeDirectoryForCurrentUser.appendingPathComponent(".vcwallet", isDirectory: true)
    }

    func configURL(keyLabel: String) -> URL {
        baseURL().appendingPathComponent("config.\(keyLabel).json")
    }

    func dbURL() -> URL {
        baseURL().appendingPathComponent("credentials.json")
    }

    func ensureBaseDirectory() throws {
        try fileManager.createDirectory(at: baseURL(), withIntermediateDirectories: true)
    }

    func loadConfig(keyLabel: String) throws -> WalletConfig {
        let url = configURL(keyLabel: keyLabel)
        guard fileManager.fileExists(atPath: url.path) else {
            throw fail("wallet is not initialized; run `wallet init --key-label \(keyLabel)`")
        }
        return try JSONDecoder().decode(WalletConfig.self, from: Data(contentsOf: url))
    }

    func loadOrCreateConfig(keyLabel: String) throws -> WalletConfig {
        let url = configURL(keyLabel: keyLabel)
        if fileManager.fileExists(atPath: url.path) {
            return try loadConfig(keyLabel: keyLabel)
        }
        let keyTag = Self.keyTag(for: keyLabel)
        let publicJwk = try SecureEnclave.publicJWK(tag: keyTag)
        let config = WalletConfig(
            keyLabel: keyLabel,
            keyTag: keyTag,
            holderDID: try didJWK(publicJwk),
            publicJwk: publicJwk,
            createdAt: isoNow()
        )
        try writeJSON(config, to: url)
        return config
    }

    func loadDB() throws -> CredentialDB {
        try ensureBaseDirectory()
        let url = dbURL()
        if !fileManager.fileExists(atPath: url.path) {
            let db = CredentialDB()
            try writeJSON(db, to: url)
            return db
        }
        return try JSONDecoder().decode(CredentialDB.self, from: Data(contentsOf: url))
    }

    func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
        try ensureBaseDirectory()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(value).write(to: url, options: [.atomic])
    }

    func resolveRecord(_ selector: String) throws -> CredentialRecord {
        try resolveRecord(selector, in: loadDB())
    }

    func resolveRecord(_ selector: String, in db: CredentialDB) throws -> CredentialRecord {
        let matches = db.credentials.filter { record in
            record.id == selector || record.id.hasPrefix(selector) || shortID(record.id) == selector
        }
        if matches.count == 1 {
            return matches[0]
        }
        if matches.isEmpty {
            throw fail("no credential matches \(selector)")
        }
        throw fail("multiple credentials match \(selector); use a longer id")
    }

    func parseCredentialInput(_ data: Data) throws -> CredentialInput {
        let trimmedString = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedString.split(separator: ".").count == 3 {
            let raw = Data(trimmedString.utf8)
            return CredentialInput(raw: raw, format: "vc+jwt", metadata: try metadataFromJWS(trimmedString))
        }

        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw fail("stdin is neither a compact JWS nor a JSON object")
        }

        if let vcJWT = object["vc_jwt"] as? String, !vcJWT.isEmpty {
            let raw = Data(vcJWT.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
            return CredentialInput(raw: raw, format: "vc+jwt", metadata: try metadataFromJWS(vcJWT))
        }

        if let credential = object["credential"] as? [String: Any] {
            let raw = try jsonData(credential, pretty: true)
            return CredentialInput(raw: raw, format: "vc+json", metadata: try metadataFromVCObject(credential))
        }

        if object["credentialSubject"] is [String: Any] {
            let raw = try jsonData(object, pretty: true)
            return CredentialInput(raw: raw, format: "vc+json", metadata: try metadataFromVCObject(object))
        }

        throw fail("JSON does not contain vc_jwt, credential, or credentialSubject")
    }

    func metadataFromJWS(_ jws: String) throws -> CredentialMetadata {
        let parts = jws.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".")
        guard parts.count == 3, let payloadData = base64URLDecode(String(parts[1])) else {
            throw fail("invalid compact JWS")
        }
        guard let payload = try JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            throw fail("JWS payload is not a JSON object")
        }
        guard let vc = payload["vc"] as? [String: Any] else {
            throw fail("JWS payload does not contain a vc object")
        }
        var metadata = try metadataFromVCObject(vc)
        metadata.id = (payload["jti"] as? String) ?? metadata.id
        metadata.issuer = (payload["iss"] as? String) ?? metadata.issuer
        metadata.subject = (payload["sub"] as? String) ?? metadata.subject
        if metadata.validUntil == nil, let exp = payload["exp"] as? Int {
            metadata.validUntil = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: TimeInterval(exp)))
        }
        return metadata
    }

    func metadataFromVCObject(_ vc: [String: Any]) throws -> CredentialMetadata {
        let subject = vc["credentialSubject"] as? [String: Any]
        let types = (vc["type"] as? [Any])?.compactMap { $0 as? String } ?? []
        let id = (vc["id"] as? String) ?? UUID().uuidString
        return CredentialMetadata(
            id: id,
            issuer: vc["issuer"] as? String,
            subject: subject?["id"] as? String,
            email: subject?["email"] as? String,
            types: types,
            validUntil: vc["validUntil"] as? String
        )
    }

    func verifyBeforeInstall(_ credential: CredentialInput, expectedIssuer: String?) throws {
        guard credential.format == "vc+jwt" else {
            fputs("wallet: warning: installing JSON VC without signature verification; use VC-JWT for verified installs\n", stderr)
            return
        }
        guard let jws = String(data: credential.raw, encoding: .utf8) else {
            throw fail("credential is not UTF-8")
        }
        try verifyVCJWT(jws, expectedIssuer: expectedIssuer)
    }

    func verifyVCJWT(_ jws: String, expectedIssuer: String?) throws {
        let parts = jws.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".")
        guard parts.count == 3 else { throw fail("VC-JWT must have three JWS parts") }
        guard
            let headerData = base64URLDecode(String(parts[0])),
            let payloadData = base64URLDecode(String(parts[1])),
            let signature = base64URLDecode(String(parts[2]))
        else { throw fail("VC-JWT contains invalid base64url") }
        guard let header = try JSONSerialization.jsonObject(with: headerData) as? [String: Any] else {
            throw fail("VC-JWT header is not JSON")
        }
        guard let payload = try JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            throw fail("VC-JWT payload is not JSON")
        }
        guard let alg = header["alg"] as? String else { throw fail("VC-JWT header missing alg") }
        guard let issuer = payload["iss"] as? String else { throw fail("VC-JWT payload missing iss") }
        if let expectedIssuer, expectedIssuer.trimmingCharacters(in: .whitespacesAndNewlines) != issuer {
            throw fail("issuer mismatch: expected \(expectedIssuer), got \(issuer)")
        }

        let metadataURL = try wellKnownURL(issuer: issuer, suffix: "jwt-vc-issuer")
        let metadata = try fetchJSONObject(metadataURL)
        guard let metadataIssuer = metadata["issuer"] as? String else {
            throw fail("issuer metadata missing issuer")
        }
        guard metadataIssuer == issuer else {
            throw fail("issuer metadata mismatch: expected \(issuer), got \(metadataIssuer)")
        }

        let jwks: [String: Any]
        if let inline = metadata["jwks"] as? [String: Any] {
            jwks = inline
        } else if let jwksURI = metadata["jwks_uri"] as? String, let url = URL(string: jwksURI) {
            jwks = try fetchJSONObject(url)
        } else {
            throw fail("issuer metadata missing jwks or jwks_uri")
        }
        guard let keys = jwks["keys"] as? [[String: Any]], !keys.isEmpty else {
            throw fail("JWKS contains no keys")
        }

        let kid = header["kid"] as? String
        let key = keys.first { jwk in
            guard let kty = jwk["kty"] as? String else { return false }
            if let kid, (jwk["kid"] as? String) != kid { return false }
            if alg == "EdDSA" { return kty == "OKP" && (jwk["crv"] as? String) == "Ed25519" }
            if alg == "ES256" { return kty == "EC" && (jwk["crv"] as? String) == "P-256" }
            return false
        } ?? keys.first

        guard let jwk = key else { throw fail("no suitable issuer key found for alg \(alg)") }
        let signingInput = Data((String(parts[0]) + "." + String(parts[1])).utf8)
        switch alg {
        case "EdDSA":
            try verifyEd25519JWS(jwk: jwk, signingInput: signingInput, signature: signature)
        case "ES256":
            try verifyES256JWS(jwk: jwk, signingInput: signingInput, signature: signature)
        default:
            throw fail("unsupported issuer JWS alg: \(alg)")
        }
    }

    func verifyEd25519JWS(jwk: [String: Any], signingInput: Data, signature: Data) throws {
        guard
            (jwk["kty"] as? String) == "OKP",
            (jwk["crv"] as? String) == "Ed25519",
            let x = jwk["x"] as? String,
            let publicBytes = base64URLDecode(x)
        else { throw fail("issuer key is not an Ed25519 public JWK") }
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: publicBytes)
        guard publicKey.isValidSignature(signature, for: signingInput) else {
            throw fail("issuer signature verification failed")
        }
    }

    func verifyES256JWS(jwk: [String: Any], signingInput: Data, signature: Data) throws {
        guard
            (jwk["kty"] as? String) == "EC",
            (jwk["crv"] as? String) == "P-256",
            let xString = jwk["x"] as? String,
            let yString = jwk["y"] as? String,
            let x = base64URLDecode(xString),
            let y = base64URLDecode(yString),
            x.count == 32, y.count == 32
        else { throw fail("issuer key is not a P-256 public JWK") }
        var sec1 = Data([0x04])
        sec1.append(x)
        sec1.append(y)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCreateWithData(sec1 as CFData, attrs as CFDictionary, &error) else {
            throw SecureEnclave.securityError("create P-256 issuer public key", error)
        }
        let derSignature = try joseECDSASignatureToDER(signature, partSize: 32)
        error = nil
        guard SecKeyVerifySignature(publicKey, .ecdsaSignatureMessageX962SHA256, signingInput as CFData, derSignature as CFData, &error) else {
            throw SecureEnclave.securityError("issuer ES256 signature verification", error)
        }
    }
}

final class SecureEnclave {
    static func createKey(tag: String) throws -> PublicJWK {
        if try keyExists(tag: tag) {
            return try publicJWK(tag: tag)
        }
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            nil
        ) else {
            throw fail("could not create Secure Enclave access control")
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessControl as String: access,
            ],
        ]
        var error: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            throw securityError("create Secure Enclave key", error)
        }
        return try publicJWK(tag: tag)
    }

    static func deleteKey(tag: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw fail("delete Secure Enclave key failed: \(statusMessage(status))")
        }
    }

    static func keyExists(tag: String) throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess { return true }
        if status == errSecItemNotFound { return false }
        throw fail("lookup Secure Enclave key failed: \(statusMessage(status))")
    }

    static func privateKey(tag: String) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let key = item else {
            throw fail("Secure Enclave key not found: \(statusMessage(status))")
        }
        return (key as! SecKey)
    }

    static func publicKey(tag: String) throws -> SecKey {
        guard let publicKey = SecKeyCopyPublicKey(try privateKey(tag: tag)) else {
            throw fail("could not copy public key")
        }
        return publicKey
    }

    static func publicJWK(tag: String) throws -> PublicJWK {
        let publicKey = try publicKey(tag: tag)
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw securityError("export public key", error)
        }
        guard data.count == 65, data.first == 0x04 else {
            throw fail("unexpected P-256 public key representation")
        }
        let x = data.subdata(in: 1..<33)
        let y = data.subdata(in: 33..<65)
        var jwk = PublicJWK(kty: "EC", crv: "P-256", x: base64URL(x), y: base64URL(y), kid: nil)
        jwk.kid = try jwkThumbprint(jwk)
        return jwk
    }

    static func sign(tag: String, message: Data) throws -> Data {
        let key = try privateKey(tag: tag)
        let algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
            throw fail("Secure Enclave key does not support ES256 signing")
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, algorithm, message as CFData, &error) as Data? else {
            throw securityError("sign with Secure Enclave key", error)
        }
        return signature
    }

    static func encrypt(tag: String, plaintext: Data) throws -> Data {
        let key = try publicKey(tag: tag)
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(key, .encrypt, algorithm) else {
            throw fail("Secure Enclave public key does not support ECIES encryption on this macOS version")
        }
        var error: Unmanaged<CFError>?
        guard let ciphertext = SecKeyCreateEncryptedData(key, algorithm, plaintext as CFData, &error) as Data? else {
            throw securityError("encrypt credential to Secure Enclave key", error)
        }
        return ciphertext
    }

    static func decrypt(tag: String, ciphertext: Data) throws -> Data {
        let key = try privateKey(tag: tag)
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(key, .decrypt, algorithm) else {
            throw fail("Secure Enclave private key does not support ECIES decryption on this macOS version")
        }
        var error: Unmanaged<CFError>?
        guard let plaintext = SecKeyCreateDecryptedData(key, algorithm, ciphertext as CFData, &error) as Data? else {
            throw securityError("decrypt credential with Secure Enclave key", error)
        }
        return plaintext
    }

    static func securityError(_ operation: String, _ error: Unmanaged<CFError>?) -> WalletCLIError {
        if let error {
            return fail("\(operation) failed: \(error.takeRetainedValue() as Error)")
        }
        return fail("\(operation) failed")
    }

    static func statusMessage(_ status: OSStatus) -> String {
        SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
    }
}

extension Data {
    var endsWithNewline: Bool {
        last == 0x0a || last == 0x0d
    }
}

func stdinIsTTY() -> Bool {
    isatty(STDIN_FILENO) == 1
}

func isoNow() -> String {
    ISO8601DateFormatter().string(from: Date())
}

func shortID(_ id: String) -> String {
    if id.count <= 18 { return id }
    let tail = id.suffix(12)
    return String(tail)
}

func stringField(_ object: [String: Any], _ name: String) throws -> String {
    guard let value = object[name] as? String, !value.isEmpty else {
        throw fail("missing required field: \(name)")
    }
    return value
}

func jsonData(_ value: Any, pretty: Bool = false) throws -> Data {
    var options: JSONSerialization.WritingOptions = [.sortedKeys]
    if pretty { options.insert(.prettyPrinted) }
    return try JSONSerialization.data(withJSONObject: value, options: options)
}

func compactJSON(_ value: Any) throws -> String {
    String(data: try jsonData(value), encoding: .utf8)!
}

func prettyJSON<T: Encodable>(_ value: T) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    return String(data: try encoder.encode(value), encoding: .utf8)!
}

func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func base64URLDecode(_ string: String) -> Data? {
    var base64 = string
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let padding = (4 - base64.count % 4) % 4
    base64 += String(repeating: "=", count: padding)
    return Data(base64Encoded: base64)
}

func jwkThumbprint(_ jwk: PublicJWK) throws -> String {
    let canonical = "{\"crv\":\"\(jwk.crv)\",\"kty\":\"\(jwk.kty)\",\"x\":\"\(jwk.x)\",\"y\":\"\(jwk.y)\"}"
    return base64URL(Data(SHA256.hash(data: Data(canonical.utf8))))
}

func didJWK(_ jwk: PublicJWK) throws -> String {
    "did:jwk:" + base64URL(try jsonData(jwk.dictionary(includeKid: false)))
}

func fetchJSONObject(_ url: URL) throws -> [String: Any] {
    let data = try fetchData(url)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw fail("response from \(url.absoluteString) is not a JSON object")
    }
    return object
}

func fetchData(_ url: URL) throws -> Data {
    let semaphore = DispatchSemaphore(value: 0)
    var result: Result<Data, Error>?
    let task = URLSession.shared.dataTask(with: url) { data, response, error in
        defer { semaphore.signal() }
        if let error {
            result = .failure(error)
            return
        }
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            result = .failure(fail("HTTP \(http.statusCode) from \(url.absoluteString)"))
            return
        }
        result = .success(data ?? Data())
    }
    task.resume()
    semaphore.wait()
    switch result {
    case .success(let data): return data
    case .failure(let error): throw error
    case .none: throw fail("no response from \(url.absoluteString)")
    }
}

func wellKnownURL(issuer: String, suffix: String) throws -> URL {
    let cleanSuffix = suffix.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    let cleanIssuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    guard var components = URLComponents(string: cleanIssuer) else {
        throw fail("invalid issuer URL: \(issuer)")
    }
    let issuerPath = (components.path as NSString).standardizingPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    if issuerPath.isEmpty || issuerPath == "." {
        components.path = "/.well-known/\(cleanSuffix)"
    } else {
        components.path = "/.well-known/\(cleanSuffix)/\(issuerPath)"
    }
    components.query = nil
    components.fragment = nil
    guard let url = components.url else {
        throw fail("could not build well-known URL for issuer \(issuer)")
    }
    return url
}

func joseECDSASignatureToDER(_ jose: Data, partSize: Int) throws -> Data {
    guard jose.count == partSize * 2 else {
        throw fail("invalid JOSE ECDSA signature length")
    }
    let r = try derInteger(jose.subdata(in: 0..<partSize))
    let s = try derInteger(jose.subdata(in: partSize..<(partSize * 2)))
    let body = Data([0x02]) + derLength(r.count) + r + Data([0x02]) + derLength(s.count) + s
    return Data([0x30]) + derLength(body.count) + body
}

func derInteger(_ bytes: Data) throws -> Data {
    var value = bytes
    while value.count > 1 && value.first == 0x00 {
        value.removeFirst()
    }
    if let first = value.first, first & 0x80 != 0 {
        value.insert(0x00, at: 0)
    }
    return value
}

func derLength(_ length: Int) -> Data {
    if length < 0x80 {
        return Data([UInt8(length)])
    }
    if length <= 0xff {
        return Data([0x81, UInt8(length)])
    }
    return Data([0x82, UInt8((length >> 8) & 0xff), UInt8(length & 0xff)])
}

func derECDSASignatureToJOSE(_ der: Data, partSize: Int) throws -> Data {
    var index = der.startIndex

    func readByte() throws -> UInt8 {
        guard index < der.endIndex else { throw fail("truncated DER signature") }
        let byte = der[index]
        index = der.index(after: index)
        return byte
    }

    func readLength() throws -> Int {
        let first = try readByte()
        if first & 0x80 == 0 { return Int(first) }
        let count = Int(first & 0x7f)
        guard count > 0 && count <= 2 else { throw fail("unsupported DER length") }
        var length = 0
        for _ in 0..<count {
            length = (length << 8) | Int(try readByte())
        }
        return length
    }

    func readInteger() throws -> Data {
        guard try readByte() == 0x02 else { throw fail("expected DER integer") }
        let length = try readLength()
        guard index + length <= der.endIndex else { throw fail("truncated DER integer") }
        var value = der.subdata(in: index..<(index + length))
        index += length
        while value.count > 0 && value.first == 0x00 {
            value.removeFirst()
        }
        guard value.count <= partSize else { throw fail("DER integer too large for JOSE signature") }
        return Data(repeating: 0, count: partSize - value.count) + value
    }

    guard try readByte() == 0x30 else { throw fail("expected DER sequence") }
    _ = try readLength()
    let r = try readInteger()
    let s = try readInteger()
    return r + s
}

do {
    try WalletCLI().run()
} catch {
    fputs("wallet: \(error)\n", stderr)
    exit(1)
}
#else
import Foundation
fputs("wallet is macOS-only because it uses Security.framework and the Secure Enclave.\n", stderr)
exit(2)
#endif
