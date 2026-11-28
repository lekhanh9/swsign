import Foundation

public enum DeveloperPortalError: Error, LocalizedError, Sendable {
    case unknown(cause: String? = nil)
    case invalidParameters(cause: String)
    case incorrectCredentials(cause: String? = nil)
    case noTeams
    case appSpecificPasswordRequired(cause: String? = nil)
    case invalidDeviceID(String)
    case deviceAlreadyRegistered(cause: String)
    case invalidCertificateRequest(cause: String)
    case certificateDoesNotExist(serial: String)
    case invalidAppIDName(String)
    case invalidBundleIdentifier(String)
    case bundleIdentifierUnavailable(cause: String)
    case appIDDoesNotExist(identifier: String)
    case maximumAppIDLimitReached(cause: String)
    case invalidAppGroup(String)
    case appGroupDoesNotExist(String)
    case invalidProvisioningProfileIdentifier(String)
    case provisioningProfileDoesNotExist(identifier: String)
    case requiresTwoFactorAuthentication
    case stepUpTwoFactorRequired(cause: String? = nil)
    case userCancelled
    case incorrectVerificationCode(cause: String? = nil)
    case authenticationHandshakeFailed(cause: String)
    case invalidAnisetteData(cause: String)
    case tooManyCertificates(cause: String)
    case tooManyAttempts(cause: String)
    case accountRepairRequired(url: URL?, message: String)
    case invalid2FAResponse(cause: String? = nil)

    public var errorDescription: String? {
        switch self {
        case .unknown(let cause): return cause ?? "An unknown error occurred."
        case .invalidParameters(let cause): return "The provided parameters are invalid: \(cause)"
        case .incorrectCredentials(let cause): return cause ?? "Your Apple ID or password is incorrect."
        case .noTeams: return "You are not a member of any development teams."
        case .appSpecificPasswordRequired(let cause): return cause ?? "An app-specific password is required."
        case .invalidDeviceID(let id): return "Invalid device UDID: \(id)"
        case .deviceAlreadyRegistered(let cause): return "Device is already registered: \(cause)"
        case .invalidCertificateRequest(let cause): return "Invalid certificate request: \(cause)"
        case .certificateDoesNotExist(let serial): return "No certificate found with serial '\(serial)'."
        case .invalidAppIDName(let name): return "Invalid App ID name: '\(name)'"
        case .invalidBundleIdentifier(let id): return "Invalid bundle identifier: '\(id)'"
        case .bundleIdentifierUnavailable(let cause): return "Bundle identifier unavailable: \(cause)"
        case .appIDDoesNotExist(let id): return "App ID '\(id)' does not exist on this team."
        case .maximumAppIDLimitReached(let cause): return "Maximum App ID limit reached: \(cause)"
        case .invalidAppGroup(let group): return "Invalid app group: '\(group)'"
        case .appGroupDoesNotExist(let group): return "App group does not exist: '\(group)'"
        case .invalidProvisioningProfileIdentifier(let id): return "Invalid provisioning profile identifier: '\(id)'"
        case .provisioningProfileDoesNotExist(let id): return "Provisioning profile '\(id)' does not exist."
        case .requiresTwoFactorAuthentication: return "This account requires two-factor authentication."
        case .stepUpTwoFactorRequired(let cause): return cause ?? "Two-factor verification required."
        case .userCancelled: return "Operation cancelled by user."
        case .incorrectVerificationCode(let cause): return cause ?? "Incorrect verification code."
        case .tooManyAttempts(let cause): return cause
        case .authenticationHandshakeFailed(let cause): return "Authentication handshake failed: \(cause)"
        case .invalidAnisetteData(let cause): return "Invalid anisette data: \(cause)"
        case .tooManyCertificates(let cause): return "Maximum number of certificates reached: \(cause)"
        case .accountRepairRequired(_, let message): return message.isEmpty ? Constants.defaultAccountRepairMessage : message
        case .invalid2FAResponse(let cause): return cause ?? "Invalid two-factor response."
        }
    }
}

public enum ServerError: LocalizedError, CustomStringConvertible, Sendable {
    case badServerResponse(reason: String, jsonPayload: String)
    case invalidResponseFormat(rawPayload: String)
    case missingKey(key: String, jsonPayload: String)
    case underlyingError(code: Int, message: String)

    public var description: String {
        switch self {
        case .badServerResponse(let reason, let jsonPayload): return "badServerResponse(\(reason)): \(jsonPayload)"
        case .invalidResponseFormat(let rawPayload): return "invalidResponseFormat: \(rawPayload)"
        case .missingKey(let key, let jsonPayload): return "missingKey(\(key)): \(jsonPayload)"
        case .underlyingError(let code, let message): return "underlyingError(\(code), \(message))"
        }
    }

    public var errorDescription: String? {
        switch self {
        case .badServerResponse(let reason, _): return "Invalid server response: \(reason)"
        case .invalidResponseFormat: return "Invalid server response format"
        case .missingKey(let key, _): return "Server response missing key '\(key)'"
        case .underlyingError(let code, let message): return "\(message) (\(code))"
        }
    }
}

public enum SignerError: Error, LocalizedError, Sendable {
    case unknown(cause: String? = nil)
    case invalidApp(cause: String)
    case missingAppBundle(path: String)
    case missingInfoPlist(path: String)
    case missingProvisioningProfile(bundleIdentifier: String)

    public var errorDescription: String? {
        switch self {
        case .unknown(let cause): return cause ?? "An unknown signing error occurred."
        case .invalidApp(let cause): return "Invalid app: \(cause)"
        case .missingAppBundle(let path): return "No app bundle found at: \(path)"
        case .missingInfoPlist(let path): return "Missing Info.plist at: \(path)"
        case .missingProvisioningProfile(let id): return "No matching provisioning profile for '\(id)'."
        }
    }
}

public enum CertificateError: Error, LocalizedError, Sendable {
    case csrGenerationFailed(cause: String)
    case pkcs12ImportFailed(cause: String)
    case pkcs12ExportFailed(cause: String)
    case decryptionFailed(cause: String? = nil)
    case invalidData(cause: String)

    public var errorDescription: String? {
        switch self {
        case .csrGenerationFailed(let cause): return "CSR generation failed: \(cause)"
        case .pkcs12ImportFailed(let cause): return "PKCS#12 import failed: \(cause)"
        case .pkcs12ExportFailed(let cause): return "PKCS#12 export failed: \(cause)"
        case .decryptionFailed(let cause): return "Decryption failed: \(cause ?? "Incorrect password")"
        case .invalidData(let cause): return "Invalid certificate data: \(cause)"
        }
    }
}
