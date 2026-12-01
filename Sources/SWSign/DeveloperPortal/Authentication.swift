import Foundation

private enum PushedCodeState {
    @TaskLocal static var handled = false
}

public extension DeveloperPortal {
    func authenticate(
        appleID unsanitizedAppleID: String,
        password: String,
        anisetteData: AnisetteData,
        xcodeVersion: String = "27.0 (27A5218g)",
        machinePassword: String? = nil,
        accountRepairHandler: DeveloperPortal.AccountRepairHandler = DeveloperPortal.defaultAccountRepairHandler,
        verificationHandler: DeveloperPortal.VerificationHandler? = nil,
        anisetteRefresher: (@Sendable () async throws -> AnisetteData)? = nil
    ) async throws -> AuthSession {
        let appleID = unsanitizedAppleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let clientDict = Self.buildClientDictionary(anisetteData: anisetteData, service: customHeaders.grandSlam.service)

        let srpClient = SRPClient()
        guard let publicKeyA = srpClient.startAuthentication() else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to initialize SRP client")
        }

        // 1. GrandSlam init
        let initParams: [String: any Sendable] = [
            "A2k": publicKeyA,
            "cpd": clientDict,
            "ps": ["s2k", "s2k_fo"],
            "o": "init",
            "u": appleID
        ]
        let initResponse = try await sendAuthenticationRequest(parameters: initParams, anisetteData: anisetteData)

        guard let c = initResponse["c"] as? String,
              let salt = initResponse["s"] as? Data,
              let iterations = initResponse["i"] as? Int,
              let serverPublicKey = initResponse["B"] as? Data else {
            throw ServerError.badServerResponse(reason: "Auth init response missing c/s/i/B", jsonPayload: prettyJSONString(from: initResponse))
        }

        let sp = initResponse["sp"] as? String
        let passwordData = Data(password.utf8)
        let digest = CryptoUtilities.sha256(passwordData)
        let inputDigest: Data = (sp == "s2k_fo") ? Data(digest.hexEncodedString().utf8) : digest
        guard let derivedKey = CryptoUtilities.pbkdf2SHA256(
            password: inputDigest,
            salt: salt,
            rounds: iterations,
            outputLength: digest.count
        ) else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "PBKDF2 key derivation failed")
        }

        guard let m1 = srpClient.processChallenge(
            username: appleID,
            password: derivedKey,
            salt: salt,
            serverPublicKey: serverPublicKey
        ) else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "SRP challenge processing failed")
        }

        // 2. GrandSlam complete
        let completeParams: [String: any Sendable] = [
            "c": c,
            "cpd": clientDict,
            "M1": m1,
            "o": "complete",
            "u": appleID
        ]
        let completeResponse = try await sendAuthenticationRequest(parameters: completeParams, anisetteData: anisetteData)

        guard let encryptedSPD = completeResponse["spd"] as? Data else {
            throw ServerError.missingKey(key: "spd", jsonPayload: prettyJSONString(from: completeResponse))
        }
        guard let serverM2 = completeResponse["M2"] as? Data else {
            throw ServerError.missingKey(key: "M2", jsonPayload: prettyJSONString(from: completeResponse))
        }
        guard srpClient.verifyServerProof(serverM2), let sharedSecret = srpClient.sessionKey() else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Server proof M2 verification failed")
        }

        guard let spdKey = CryptoUtilities.hmacSHA256(key: sharedSecret, strings: ["extra data key:"]),
              let spdIV = CryptoUtilities.hmacSHA256(key: sharedSecret, strings: ["extra data iv:"]),
              let decryptedSPD = CryptoUtilities.aesCBCDecrypt(key: spdKey, iv: spdIV, ciphertext: encryptedSPD),
              let spdDict = parsePlistOrJSON(decryptedSPD) else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to decrypt SPD payload")
        }

        let adsid = spdDict["adsid"] as? String
        let dsidFallback = (spdDict["dsid"] as? CustomStringConvertible)?.description
        guard let dsid = adsid ?? dsidFallback else {
            throw ServerError.missingKey(key: "adsid", jsonPayload: prettyJSONString(from: spdDict))
        }
        guard let idmsToken = (spdDict["GsIdmsToken"] as? String) ?? (spdDict["idmsToken"] as? String) else {
            throw ServerError.missingKey(key: "GsIdmsToken", jsonPayload: prettyJSONString(from: spdDict))
        }

        let statusDict = completeResponse["Status"] as? [String: any Sendable]
        let authType = (statusDict?["au"] as? String)
            ?? (completeResponse["au"] as? String)
            ?? ((statusDict?["hsc"] as? Int) == 409 ? "pushedCode" : nil)

        let twoFactorCtx = TwoFactorAuthContext(
            dsid: dsid,
            idmsToken: idmsToken,
            anisetteData: anisetteData,
            xcodeVersion: xcodeVersion
        )

        switch authType {
        case "trustedDeviceSecondaryAuth", "trustedDevice", "secondaryAuth", "sms", "voice", "phone", "pushedCode":
            let pushed = (authType == "pushedCode")
            guard !pushed || !PushedCodeState.handled else {
                throw DeveloperPortalError.requiresTwoFactorAuthentication
            }
            let isTrusted = pushed || authType == "trustedDeviceSecondaryAuth" || authType == "trustedDevice"
            try await handle2FARequest(
                isTrustedDevice: isTrusted,
                completeResponse: completeResponse,
                statusDict: statusDict,
                context: twoFactorCtx,
                verificationHandler: verificationHandler,
                codeAlreadySent: pushed
            )
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let refreshed = (try? await anisetteRefresher?()) ?? anisetteData
            return try await PushedCodeState.$handled.withValue(PushedCodeState.handled || pushed) {
                try await authenticate(
                    appleID: unsanitizedAppleID,
                    password: password,
                    anisetteData: refreshed,
                    xcodeVersion: xcodeVersion,
                    machinePassword: machinePassword,
                    accountRepairHandler: accountRepairHandler,
                    verificationHandler: verificationHandler,
                    anisetteRefresher: anisetteRefresher
                )
            }

        case "repair":
            let urlStr = (completeResponse["repairUrl"] as? String)
                ?? (completeResponse["url"] as? String)
                ?? (statusDict?["url"] as? String)
            let repairURL = urlStr.flatMap(URL.init(string:)) ?? Constants.URLs.developerAccount
            let msg = (statusDict?["em"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let finalMsg = (msg?.isEmpty == false) ? msg! : Constants.defaultAccountRepairMessage
            if try await accountRepairHandler(repairURL, finalMsg) == .cancel {
                throw DeveloperPortalError.accountRepairRequired(url: repairURL, message: finalMsg)
            }

        default:
            break
        }

        guard let sessionKey = spdDict["sk"] as? Data,
              let tokenCookie = spdDict["c"] as? Data else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Missing sk/c in SPD")
        }

        let petToken = Self.extractPETToken(from: spdDict)
        let app = customHeaders.grandSlam.authApp

        // Phase 2 split: com.apple.gs.xcode.auth requires Mac ClientInfo & User-Agent
        let rawTokenAnisette = (try? await anisetteRefresher?()) ?? anisetteData
        let tokenAnisette = (app == Constants.GrandSlam.authApp) ? Self.macClaimedAnisette(from: rawTokenAnisette) : rawTokenAnisette

        let fetched = try await requestAppToken(
            app: app,
            dsid: dsid,
            tokenCookie: tokenCookie,
            sessionKey: sessionKey,
            idmsToken: idmsToken,
            anisetteData: tokenAnisette,
            xcodeVersion: xcodeVersion,
            context: twoFactorCtx,
            verificationHandler: verificationHandler
        )

        let apiSession = Session(
            dsid: dsid,
            authToken: fetched.token,
            anisetteData: tokenAnisette,
            xcodeVersion: xcodeVersion,
            machinePassword: machinePassword,
            creationDate: fetched.creationDate,
            expirationDate: fetched.expirationDate,
            timeToLive: fetched.timeToLive,
            idmsToken: idmsToken,
            petToken: petToken,
            sessionKey: sessionKey,
            tokenCookie: tokenCookie
        )
        let account = try await fetchAccount(session: apiSession)
        return AuthSession(account: account, session: apiSession)
    }

    /// Exchanges retained GrandSlam `idmsToken` (or `petToken`) + `sessionKey` (`sk`) +
    /// `tokenCookie` (`c`) for a fresh `com.apple.gs.xcode.auth` token without repeating SRP or 2FA.
    func refreshAuthToken(
        session currentSession: Session,
        anisetteData: AnisetteData? = nil,
        verificationHandler: DeveloperPortal.VerificationHandler? = nil
    ) async throws -> Session {
        guard let sessionKey = currentSession.sessionKey, !sessionKey.isEmpty,
              let tokenCookie = currentSession.tokenCookie, !tokenCookie.isEmpty else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Session is missing renewal credentials (sk/c)")
        }

        var candidateTokens: [String] = []
        if let idms = currentSession.idmsToken, !idms.isEmpty {
            candidateTokens.append(idms)
        }
        if let pet = currentSession.petToken, !pet.isEmpty, !candidateTokens.contains(pet) {
            candidateTokens.append(pet)
        }
        guard !candidateTokens.isEmpty else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Session is missing idmsToken/petToken")
        }

        let app = customHeaders.grandSlam.authApp
        let baseAnisette = anisetteData ?? currentSession.anisetteData
        let tokenAnisette = (app == Constants.GrandSlam.authApp) ? Self.macClaimedAnisette(from: baseAnisette) : baseAnisette

        var lastError: Error?
        for candidateToken in candidateTokens {
            let ctx = TwoFactorAuthContext(
                dsid: currentSession.dsid,
                idmsToken: candidateToken,
                anisetteData: baseAnisette,
                xcodeVersion: currentSession.xcodeVersion
            )
            do {
                let fetched = try await requestAppToken(
                    app: app,
                    dsid: currentSession.dsid,
                    tokenCookie: tokenCookie,
                    sessionKey: sessionKey,
                    idmsToken: candidateToken,
                    anisetteData: tokenAnisette,
                    xcodeVersion: currentSession.xcodeVersion,
                    context: ctx,
                    verificationHandler: verificationHandler
                )
                return Session(
                    dsid: currentSession.dsid,
                    authToken: fetched.token,
                    anisetteData: tokenAnisette,
                    xcodeVersion: currentSession.xcodeVersion,
                    machinePassword: currentSession.machinePassword,
                    creationDate: fetched.creationDate,
                    expirationDate: fetched.expirationDate,
                    timeToLive: fetched.timeToLive,
                    idmsToken: currentSession.idmsToken,
                    petToken: currentSession.petToken,
                    sessionKey: sessionKey,
                    tokenCookie: tokenCookie
                )
            } catch DeveloperPortalError.userCancelled {
                throw DeveloperPortalError.userCancelled
            } catch {
                lastError = error
            }
        }

        throw lastError ?? DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to renew GrandSlam app token")
    }

    static func isSessionExpiredError(_ error: Error) -> Bool {
        if case ServerError.underlyingError(let code, let message) = error {
            if code == 1100 { return true }
            let lower = message.lowercased()
            if lower.contains("session has expired") || lower.contains("session expired") {
                return true
            }
        }
        let nsError = error as NSError
        if nsError.code == 1100 {
            return true
        }
        let lowerDesc = error.localizedDescription.lowercased()
        return lowerDesc.contains("session has expired") || lowerDesc.contains("session expired")
    }

    private func requestAppToken(
        app: String,
        dsid: String,
        tokenCookie: Data,
        sessionKey: Data,
        idmsToken: String,
        anisetteData: AnisetteData,
        xcodeVersion: String,
        context: TwoFactorAuthContext,
        verificationHandler: VerificationHandler?
    ) async throws -> FetchedAuthToken {
        guard let checksum = CryptoUtilities.hmacSHA256(key: sessionKey, strings: ["apptokens", dsid, app]) else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to compute apptokens checksum")
        }

        let appTokenParams: [String: any Sendable] = [
            "app": [app],
            "c": tokenCookie,
            "checksum": checksum,
            "cpd": Self.buildClientDictionary(anisetteData: anisetteData, service: customHeaders.grandSlam.service),
            "o": "apptokens",
            "t": idmsToken,
            "u": dsid
        ]

        return try await fetchAuthToken(
            app: app,
            parameters: appTokenParams,
            sessionKey: sessionKey,
            anisetteData: anisetteData,
            xcodeVersion: xcodeVersion,
            context: context,
            verificationHandler: verificationHandler
        )
    }

    internal static func extractPETToken(from decryptedDictionary: [String: any Sendable]) -> String? {
        if let tokenMap = decryptedDictionary["t"] as? [String: any Sendable] {
            if let petDict = tokenMap["com.apple.gs.idms.pet"] as? [String: any Sendable],
               let pet = petDict["token"] as? String, !pet.isEmpty {
                return pet
            }
            if let pet = tokenMap["com.apple.gs.idms.pet"] as? String, !pet.isEmpty {
                return pet
            }
        }
        if let pet = decryptedDictionary["pet"] as? String, !pet.isEmpty {
            return pet
        }
        return nil
    }

    // MARK: - ClientInfo & Header Helpers

    static func sanitizeHTTPHeaderValue(_ value: String) -> String {
        value
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .joined(separator: " ")
    }

    static func developerPortalClientInfo(from raw: String) -> String {
        let sanitized = sanitizeHTTPHeaderValue(raw)
        let isMacClaim = sanitized.contains("<Mac") || sanitized.contains("Mac OS X;")
        if !isMacClaim {
            return AnisetteConstants.defaultClientInfo
        }
        if sanitized.contains("<macOS;") {
            return sanitized.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
        }
        return sanitized
    }

    static func macClaimedAnisette(from base: AnisetteData) -> AnisetteData {
        let sanitized = sanitizeHTTPHeaderValue(base.clientInfo)
        let isMacClaim = sanitized.contains("<Mac") || sanitized.contains("Mac OS X;")
        let normalizedCI: String
        let normalizedUA: String
        if !isMacClaim {
            normalizedCI = AnisetteConstants.defaultClientInfo
            normalizedUA = AnisetteConstants.defaultUserAgent
        } else if sanitized.contains("<macOS;") {
            normalizedCI = sanitized.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
            normalizedUA = sanitizeHTTPHeaderValue(base.userAgent)
        } else {
            normalizedCI = sanitized
            normalizedUA = sanitizeHTTPHeaderValue(base.userAgent)
        }
        return AnisetteData(
            machineID: base.machineID,
            oneTimePassword: base.oneTimePassword,
            localUserID: base.localUserID,
            routingInfo: base.routingInfo,
            deviceID: base.deviceID,
            serialNumber: base.serialNumber,
            clientInfo: normalizedCI,
            userAgent: normalizedUA,
            clientTime: base.clientTime,
            locale: base.locale,
            timeZone: base.timeZone
        )
    }

    static func buildClientDictionary(anisetteData: AnisetteData, service: String = Constants.GrandSlam.service) -> [String: any Sendable] {
        let trimmedRinfo = anisetteData.routingInfo.trimmingCharacters(in: .whitespacesAndNewlines)
        let rinfoValue: any Sendable = Int64(trimmedRinfo) ?? anisetteData.routingInfo
        return [
            "bootstrap": true,
            "icscrec": true,
            "pbe": false,
            "prkgen": true,
            "svct": service,
            "loc": anisetteData.locale,
            "X-Apple-Locale": anisetteData.locale,
            "X-Apple-I-Locale": anisetteData.locale,
            "X-Apple-I-MD": anisetteData.oneTimePassword,
            "X-Apple-I-MD-M": anisetteData.machineID,
            "X-Mme-Device-Id": anisetteData.deviceID,
            "X-Apple-I-MD-LU": anisetteData.localUserID,
            "X-Apple-I-MD-RINFO": rinfoValue,
            "X-Apple-I-SRL-NO": anisetteData.serialNumber,
            "X-Apple-I-Client-Time": anisetteData.clientTime,
            "X-Apple-I-TimeZone": anisetteData.timeZone,
            "X-MMe-Client-Info": sanitizeHTTPHeaderValue(anisetteData.clientInfo)
        ]
    }

    func sendAuthenticationRequest(
        parameters requestParameters: [String: any Sendable],
        anisetteData: AnisetteData,
        xcodeVersion: String? = nil
    ) async throws -> [String: any Sendable] {
        let h = customHeaders
        let payload: [String: any Sendable] = [
            "Header": ["Version": h.grandSlam.headerVersion],
            "Request": requestParameters
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: payload, format: .xml, options: 0)

        var request = URLRequest(url: Constants.URLs.grandSlamAuth)
        request.httpMethod = "POST"
        request.httpBody = plistData

        let isAppTokens = (requestParameters["o"] as? String) == "apptokens"
        let gsUA: String = {
            if isAppTokens {
                let ua = Self.sanitizeHTTPHeaderValue(anisetteData.userAgent)
                return ua.isEmpty ? AnisetteConstants.defaultUserAgent : ua
            }
            let ua = Self.sanitizeHTTPHeaderValue(h.grandSlam.userAgent.isEmpty ? anisetteData.userAgent : h.grandSlam.userAgent)
            return ua.isEmpty ? AnisetteConstants.defaultUserAgent : ua
        }()

        request.setValue("text/xml", forHTTPHeaderField: "Content-Type")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
        request.setValue(Self.sanitizeHTTPHeaderValue(anisetteData.clientInfo), forHTTPHeaderField: "X-MMe-Client-Info")
        request.setValue(anisetteData.machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
        request.setValue(anisetteData.deviceID, forHTTPHeaderField: "X-Mme-Device-Id")
        request.setValue(gsUA, forHTTPHeaderField: "User-Agent")
        request.setValue("close", forHTTPHeaderField: "Connection")

        if isAppTokens {
            request.setValue(h.grandSlam.authApp, forHTTPHeaderField: "X-Apple-App-Info")
            request.setValue(xcodeVersion ?? "27.0 (27A5218g)", forHTTPHeaderField: "X-Xcode-Version")
        }

        let (data, response) = try await session.performRequest(request)
        let statusCode = (response as? HTTPURLResponse)?.safeStatusCode ?? 0
        guard !data.isEmpty else {
            throw ServerError.badServerResponse(reason: "Auth endpoint returned 0 bytes (HTTP \(statusCode))", jsonPayload: "")
        }

        guard let responseDict = parsePlistOrJSON(data) else {
            throw ServerError.invalidResponseFormat(rawPayload: String(data: data, encoding: .utf8) ?? "")
        }

        let dict = (responseDict["Response"] as? [String: any Sendable]) ?? responseDict
        guard let status = dict["Status"] as? [String: any Sendable] else {
            throw ServerError.missingKey(key: "Status", jsonPayload: prettyJSONString(from: responseDict))
        }

        let errorCode = status["ec"] as? Int ?? 0
        if errorCode != 0 {
            let errorDesc = status["em"] as? String
            switch errorCode {
            case GrandSlamAuthErrorCodes.incorrectCredentials:
                throw DeveloperPortalError.incorrectCredentials(cause: errorDesc)
            case GrandSlamAuthErrorCodes.appSpecificPasswordRequired, GrandSlamAuthErrorCodes.appSpecificPasswordRequiredFallback:
                throw DeveloperPortalError.appSpecificPasswordRequired(cause: errorDesc)
            case GrandSlamAuthErrorCodes.incorrectVerificationCode:
                throw DeveloperPortalError.incorrectVerificationCode(cause: errorDesc)
            case GrandSlamAuthErrorCodes.stepUpVerificationRequired:
                throw DeveloperPortalError.stepUpTwoFactorRequired(cause: errorDesc)
            default:
                throw ServerError.underlyingError(code: errorCode, message: errorDesc ?? "Authentication failed")
            }
        }
        return dict
    }

    // MARK: - App Tokens & 2FA

    private struct FetchedAuthToken {
        let token: String
        let creationDate: Date
        let expirationDate: Date?
        let timeToLive: TimeInterval?
    }

    private struct TwoFactorAuthContext {
        let dsid: String
        let idmsToken: String
        let anisetteData: AnisetteData
        let xcodeVersion: String
    }

    private enum TwoFactorValidationResult {
        case success
        case retry(message: String)
    }

    private func fetchAuthToken(
        app: String,
        parameters: [String: any Sendable],
        sessionKey: Data,
        anisetteData: AnisetteData,
        xcodeVersion: String,
        context: TwoFactorAuthContext,
        verificationHandler: VerificationHandler?
    ) async throws -> FetchedAuthToken {
        var responseDict: [String: any Sendable]
        do {
            responseDict = try await sendAuthenticationRequest(parameters: parameters, anisetteData: anisetteData, xcodeVersion: xcodeVersion)
        } catch DeveloperPortalError.stepUpTwoFactorRequired {
            guard let verificationHandler else { throw DeveloperPortalError.requiresTwoFactorAuthentication }
            // Trigger trusted-device 2FA push before prompting when Apple requests step-up verification (-22411).
            var preSent = false
            if (try? await sendTrustedDeviceCodeRequest(context: context)) != nil {
                preSent = true
            }
            try await handle2FARequest(
                isTrustedDevice: true,
                completeResponse: nil,
                statusDict: nil,
                context: context,
                verificationHandler: verificationHandler,
                codeAlreadySent: preSent
            )
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            responseDict = try await sendAuthenticationRequest(parameters: parameters, anisetteData: anisetteData, xcodeVersion: xcodeVersion)
        }

        guard let encryptedToken = responseDict["et"] as? Data else {
            throw ServerError.missingKey(key: "et", jsonPayload: prettyJSONString(from: responseDict))
        }
        guard encryptedToken.count > 35 else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Encrypted token too short")
        }

        let aad = Data(encryptedToken[..<3])
        let nonce = Data(encryptedToken[3..<19])
        let ciphertext = Data(encryptedToken[19..<(encryptedToken.count - 16)])
        let tag = Data(encryptedToken[(encryptedToken.count - 16)...])

        guard let tokenPlain = CryptoUtilities.aesGCMDecrypt(key: sessionKey, nonce: nonce, aad: aad, ciphertext: ciphertext, tag: tag),
              let tokensDict = parsePlistOrJSON(tokenPlain) else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to AES-GCM decrypt auth token")
        }

        guard let appTokens = tokensDict["t"] as? [String: any Sendable],
              let tokens = appTokens[app] as? [String: any Sendable],
              let authToken = tokens["token"] as? String else {
            throw ServerError.missingKey(key: "t/\(app)/token", jsonPayload: prettyJSONString(from: tokensDict))
        }

        let now = Date()
        let (expirationDate, ttl) = Self.extractTokenExpiry(from: tokens, now: now)

        return FetchedAuthToken(token: authToken, creationDate: now, expirationDate: expirationDate, timeToLive: ttl)
    }

    internal static func extractTokenExpiry(
        from tokens: [String: any Sendable],
        now: Date = Date()
    ) -> (expirationDate: Date?, timeToLive: TimeInterval?) {
        func numericValue(_ raw: Any?) -> Double? {
            if let d = raw as? Double { return d }
            if let i = raw as? Int { return Double(i) }
            if let n = raw as? NSNumber { return n.doubleValue }
            if let s = raw as? String, let d = Double(s.trimmingCharacters(in: .whitespacesAndNewlines)) { return d }
            return nil
        }

        func dateValue(_ raw: Any?) -> Date? {
            if let date = raw as? Date { return date }
            if let str = raw as? String, let parsed = ISO8601DateFormatter().date(from: str) { return parsed }
            if let num = numericValue(raw), num > 1_000_000_000 {
                let seconds = num > 1_000_000_000_000 ? (num / 1000.0) : num
                return Date(timeIntervalSince1970: seconds)
            }
            return nil
        }

        if let parsed = dateValue(tokens["expiry"]) ?? dateValue(tokens["expiry-date"]) {
            return (parsed, parsed.timeIntervalSince(now))
        }
        if let duration = numericValue(tokens["duration"]) ?? numericValue(tokens["ttl"]), duration > 0 {
            return (now.addingTimeInterval(duration), duration)
        }
        return (nil, nil)
    }

    private func handle2FARequest(
        isTrustedDevice: Bool,
        completeResponse: [String: any Sendable]?,
        statusDict: [String: any Sendable]?,
        context: TwoFactorAuthContext,
        verificationHandler: VerificationHandler?,
        codeAlreadySent: Bool
    ) async throws {
        guard let verificationHandler else {
            throw DeveloperPortalError.requiresTwoFactorAuthentication
        }

        let phoneNumbers = parseTrustedPhoneNumbers(from: completeResponse)
        let preferred: TwoFactorDeliveryMode = isTrustedDevice ? .trustedDevice : .sms
        var req: TwoFactorRequest = codeAlreadySent
            ? .trustedDevice(error: nil)
            : .selectDeliveryMethod(preferredMode: preferred, phoneNumbers: phoneNumbers)
        var selectedMode: TwoFactorDeliveryMode? = codeAlreadySent ? .trustedDevice : nil
        var activePhoneID = phoneNumbers.first?.id ?? "1"

        while true {
            switch try await verificationHandler(req) {
            case .requestTrustedDevice:
                try await sendTrustedDeviceCodeRequest(context: context)
                selectedMode = .trustedDevice
                req = .trustedDevice(error: nil)
            case .requestSMS(let phoneID):
                try await sendPhoneCodeRequest(mode: "sms", phoneID: phoneID, context: context)
                selectedMode = .sms
                activePhoneID = phoneID
                req = .sms(phoneNumbers: phoneNumbers, activeID: phoneID, error: nil)
            case .requestVoice(let phoneID):
                try await sendPhoneCodeRequest(mode: "voice", phoneID: phoneID, context: context)
                selectedMode = .voice
                activePhoneID = phoneID
                req = .voice(phoneNumbers: phoneNumbers, activeID: phoneID, error: nil)
            case .verificationCode(let code):
                let res: TwoFactorValidationResult
                switch selectedMode ?? .trustedDevice {
                case .trustedDevice:
                    res = try await validateTrustedDevice2FACode(code: code, context: context)
                case .sms:
                    res = try await validatePhone2FACode(code: code, phoneID: activePhoneID, mode: "sms", context: context)
                case .voice:
                    res = try await validatePhone2FACode(code: code, phoneID: activePhoneID, mode: "voice", context: context)
                }
                switch res {
                case .success: return
                case .retry(let msg):
                    switch selectedMode ?? .trustedDevice {
                    case .trustedDevice: req = .trustedDevice(error: msg)
                    case .sms: req = .sms(phoneNumbers: phoneNumbers, activeID: activePhoneID, error: msg)
                    case .voice: req = .voice(phoneNumbers: phoneNumbers, activeID: activePhoneID, error: msg)
                    }
                }
            case .cancel:
                throw DeveloperPortalError.userCancelled
            }
        }
    }

    private func sendTrustedDeviceCodeRequest(context: TwoFactorAuthContext) async throws {
        var req = make2FARequest(url: Constants.URLs.trustedDevice, context: context)
        req.httpMethod = "GET"
        let (data, resp) = try await session.performRequest(req)
        let code = (resp as? HTTPURLResponse)?.safeStatusCode ?? 0
        try throwIfXMLUIAlert(in: data)
        guard code == HTTPStatusCodes.ok else {
            throw ServerError.badServerResponse(reason: "Trusted device 2FA request failed (HTTP \(code))", jsonPayload: "")
        }
    }

    private func sendPhoneCodeRequest(mode: String, phoneID: String, context: TwoFactorAuthContext) async throws {
        var req = make2FARequest(url: Constants.URLs.phonePutURL(mode: mode), context: context)
        req.httpMethod = "POST"
        req.httpBody = try PropertyListSerialization.data(
            fromPropertyList: ["serverInfo": ["mode": mode, "phoneNumber.id": phoneID]],
            format: .xml,
            options: 0
        )
        let (data, resp) = try await session.performRequest(req)
        let code = (resp as? HTTPURLResponse)?.safeStatusCode ?? 0
        try throwIfXMLUIAlert(in: data)
        if let dict = parsePlistOrJSON(data), let ec = dict["ec"] as? Int, ec != 0 {
            let em = (dict["em"] as? String) ?? "Phone 2FA request failed"
            throw ServerError.underlyingError(code: ec, message: em)
        }
        guard code == HTTPStatusCodes.ok else {
            throw ServerError.badServerResponse(reason: "Phone 2FA request failed (HTTP \(code))", jsonPayload: "")
        }
    }

    private func throwIfXMLUIAlert(in data: Data) throws {
        guard let str = String(data: data, encoding: .utf8), !str.contains("<pinView") else { return }
        guard let alertRange = str.range(of: #"<alert(?![^>]*\bid=)[^>]*>"#, options: .regularExpression) else { return }
        let tag = String(str[alertRange])
        if let msgRange = tag.range(of: #"(?<=message=")[^"]+"#, options: .regularExpression) {
            throw DeveloperPortalError.invalid2FAResponse(cause: String(tag[msgRange]))
        }
        if let titleRange = tag.range(of: #"(?<=title=")[^"]+"#, options: .regularExpression) {
            throw DeveloperPortalError.invalid2FAResponse(cause: String(tag[titleRange]))
        }
    }

    private func validateTrustedDevice2FACode(code: String, context: TwoFactorAuthContext) async throws -> TwoFactorValidationResult {
        var req = make2FARequest(url: Constants.URLs.grandSlamValidate, context: context)
        req.httpMethod = "POST"
        req.httpBody = Data()
        req.setValue(code, forHTTPHeaderField: "security-code")
        req.setValue(context.dsid, forHTTPHeaderField: "X-Apple-I-DSID")
        let (data, resp) = try await session.performRequest(req)
        return try parse2FAVerifyResponse(data: data, statusCode: (resp as? HTTPURLResponse)?.safeStatusCode ?? 0)
    }

    private func validatePhone2FACode(code: String, phoneID: String, mode: String, context: TwoFactorAuthContext) async throws -> TwoFactorValidationResult {
        var req = make2FARequest(url: Constants.URLs.phoneSecurityCode, context: context)
        req.httpMethod = "POST"
        req.httpBody = try PropertyListSerialization.data(
            fromPropertyList: ["securityCode.code": code, "serverInfo": ["mode": mode, "phoneNumber.id": phoneID]],
            format: .xml,
            options: 0
        )
        let (data, resp) = try await session.performRequest(req)
        return try parse2FAVerifyResponse(data: data, statusCode: (resp as? HTTPURLResponse)?.safeStatusCode ?? 0)
    }

    private func parse2FAVerifyResponse(data: Data, statusCode: Int) throws -> TwoFactorValidationResult {
        let dict = parsePlistOrJSON(data)
        let inner = (dict?["Response"] as? [String: any Sendable]) ?? dict
        let status = inner?["Status"] as? [String: any Sendable]
        let ec = (status?["ec"] as? Int) ?? (inner?["ec"] as? Int) ?? 0
        let em = (status?["em"] as? String) ?? (inner?["em"] as? String)
        if ec == GrandSlamAuthErrorCodes.incorrectVerificationCode {
            return .retry(message: em ?? "Incorrect verification code")
        }
        if ec != 0 {
            throw ServerError.underlyingError(code: ec, message: em ?? "2FA error")
        }
        if statusCode == HTTPStatusCodes.ok || statusCode == HTTPStatusCodes.noContent {
            return .success
        }
        return .retry(message: em ?? HTTPStatusCodes.localizedDescription(for: statusCode))
    }

    private func make2FARequest(url: URL, context: TwoFactorAuthContext) -> URLRequest {
        let token = Data("\(context.dsid):\(context.idmsToken)".utf8).base64EncodedString()
        var request = URLRequest(url: url)
        let a = context.anisetteData
        let h = customHeaders
        let headers: [String: String] = [
            "Accept": "application/x-buddyml",
            "Accept-Language": "en-us",
            "Content-Type": "application/x-plist",
            "User-Agent": h.developerServices.userAgent,
            "X-Apple-App-Info": h.grandSlam.authApp,
            "X-Xcode-Version": context.xcodeVersion,
            "X-Apple-Identity-Token": token,
            "X-Apple-I-DSID": context.dsid,
            "X-Apple-I-MD": a.oneTimePassword,
            "X-Apple-I-MD-M": a.machineID,
            "X-Mme-Device-Id": a.deviceID,
            "X-MMe-Client-Info": Self.sanitizeHTTPHeaderValue(a.clientInfo),
            "X-Apple-I-MD-LU": a.localUserID,
            "X-Apple-I-MD-RINFO": a.routingInfo,
            "X-Apple-I-SRL-NO": a.serialNumber,
            "X-Apple-I-Client-Time": a.clientTime,
            "X-Apple-Locale": a.locale,
            "X-Apple-I-TimeZone": a.timeZone,
            "Connection": "close"
        ]
        headers.forEach { request.setValue($1, forHTTPHeaderField: $0) }
        return request
    }

    private func parseTrustedPhoneNumbers(from dict: [String: any Sendable]?) -> [TrustedPhoneNumber] {
        let list = (dict?["trustedPhoneNumbers"] as? [[String: any Sendable]])
            ?? (dict?["phoneNumbers"] as? [[String: any Sendable]])
            ?? []
        return list.compactMap { item in
            guard let id = (item["id"] as? CustomStringConvertible)?.description else { return nil }
            let num = (item["numberWithDialCode"] as? String)
                ?? (item["obfuscatedNumber"] as? String)
                ?? "Phone \(id)"
            return TrustedPhoneNumber(id: id, number: num)
        }
    }

    private func parsePlistOrJSON(_ data: Data) -> [String: any Sendable]? {
        (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: any Sendable]
            ?? (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: any Sendable]
    }
}
