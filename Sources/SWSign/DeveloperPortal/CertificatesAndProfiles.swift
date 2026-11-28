import Foundation

public extension DeveloperPortal {
    func fetchCertificates(for team: Team, session: Session) async throws -> [X509Certificate] {
        let endpoint: X509Certificate.CertificateEndpoint = (team.type != .free) ? .developerPortal : .developerServices2
        var request = URLRequest(url: endpoint.url)
        request.httpMethod = "GET"

        switch endpoint {
        case .developerPortal:
            let resp: CertificatesResponseDeveloperPortal = try await sendServicesRequest(request, session: session, team: team)
            return resp.data?.compactMap { $0.toCertificate() } ?? []
        case .developerServices2:
            let resp: CertificatesResponseDeveloperServices2 = try await sendServicesRequest(request, session: session, team: team)
            return resp.data?.compactMap { $0.toCertificate() } ?? []
        }
    }

    func addCertificate(machineName: String, type: CertificateType = .development, to team: Team, session: Session) async throws -> KeyStore {
        if team.type == .free && type.isPaidOnly {
            throw DeveloperPortalError.invalidParameters(cause: "Free accounts only support Development certificates.")
        }
        let certRequest = try CertificateRequest(machineName: machineName)
        let params = [
            "csrContent": String(decoding: certRequest.csrData, as: UTF8.self),
            "machineName": machineName,
            "machineId": UUID().uuidString.uppercased()
        ]
        let submitURL = (type.category == .distribution) ? Constants.URLs.submitDistributionCSR : Constants.URLs.submitDevelopmentCSR
        let response: AddCertificateResponse = try await sendRequest(
            url: submitURL,
            additionalParameters: params,
            session: session,
            team: team,
            resultCodeHandler: { code, message in
                switch code {
                case DeveloperPortalResultCodes.invalidCertificateRequest:
                    return DeveloperPortalError.invalidCertificateRequest(cause: message)
                case DeveloperPortalResultCodes.maximumCertificatesReached, DeveloperPortalResultCodes.maximumCertificatesReachedAlternate:
                    return DeveloperPortalError.tooManyCertificates(cause: message)
                default:
                    return nil
                }
            }
        )

        let cert: X509Certificate
        if let direct = response.certRequest?.toCertificate() {
            cert = direct
        } else {
            let serial = response.certRequest?.serialNumber
            let certId = response.certRequest?.certificateId ?? response.certRequest?.certRequestId
            let allCerts = try await fetchCertificates(for: team, session: session)
            guard let matched = allCerts.first(where: {
                (serial != nil && $0.serialNumber.caseInsensitiveCompare(serial!) == .orderedSame) ||
                (certId != nil && $0.identifier == certId)
            }) else {
                throw ServerError.badServerResponse(reason: "Failed to retrieve new certificate", jsonPayload: "")
            }
            cert = matched
        }
        return KeyStore(certificate: cert, privateKey: certRequest.privateKey)
    }

    func revokeCertificate(_ certificate: X509Certificate, for team: Team, session: Session) async throws -> Bool {
        let certID = certificate.identifier ?? certificate.serialNumber
        let endpoint = certificate.sourceEndpoint ?? ((team.type != .free) ? .developerPortal : .developerServices2)
        var req = URLRequest(url: endpoint.url.appendingPathComponent(certID))
        req.httpMethod = "DELETE"
        let _: EmptyResponse = try await sendServicesRequest(req, session: session, team: team)
        return true
    }

    func fetchAppIDs(for team: Team, session: Session) async throws -> [AppID] {
        let resp: ListAppIDsResponse = try await sendRequest(url: Constants.URLs.listAppIDs, session: session, team: team)
        return resp.appIds ?? []
    }

    func addAppID(withName name: String, bundleIdentifier: String, team: Team, session: Session) async throws -> AppID {
        let resp: AppIDResponse = try await sendRequest(
            url: Constants.URLs.addAppID,
            additionalParameters: ["name": name, "identifier": bundleIdentifier],
            session: session,
            team: team,
            resultCodeHandler: { code, msg in
                if code == DeveloperPortalResultCodes.bundleIdentifierUnavailable {
                    return DeveloperPortalError.bundleIdentifierUnavailable(cause: msg)
                }
                if code == DeveloperPortalResultCodes.maximumAppIDLimitReached {
                    return DeveloperPortalError.maximumAppIDLimitReached(cause: msg)
                }
                return nil
            }
        )
        guard let appId = resp.appId else {
            throw ServerError.badServerResponse(reason: "Missing appId in response", jsonPayload: "")
        }
        return appId
    }

    func deleteAppID(_ appID: AppID, for team: Team, session: Session) async throws -> Bool {
        let _: EmptyResponse = try await sendRequest(
            url: Constants.URLs.deleteAppID,
            additionalParameters: ["appIdId": appID.identifier],
            session: session,
            team: team
        )
        return true
    }

    func fetchAppGroups(for team: Team, session: Session) async throws -> [AppGroup] {
        let resp: ListAppGroupsResponse = try await sendRequest(url: Constants.URLs.listApplicationGroups, session: session, team: team)
        return resp.applicationGroupList ?? []
    }

    func addAppGroup(name: String, groupIdentifier: String, team: Team, session: Session) async throws -> AppGroup {
        let resp: AppGroupResponse = try await sendRequest(
            url: Constants.URLs.addApplicationGroup,
            additionalParameters: ["name": name, "identifier": groupIdentifier],
            session: session,
            team: team
        )
        guard let group = resp.applicationGroup else {
            throw ServerError.badServerResponse(reason: "Missing applicationGroup", jsonPayload: "")
        }
        return group
    }

    func assignAppGroups(_ appGroups: [AppGroup], to appID: AppID, team: Team, session: Session) async throws -> AppID {
        let params: [String: any Sendable] = [
            "appIdId": appID.identifier,
            "applicationGroups": appGroups.map(\.groupID)
        ]
        let resp: AppIDResponse = try await sendRequest(
            url: Constants.URLs.assignApplicationGroup,
            additionalParameters: params,
            session: session,
            team: team,
            resultCodeHandler: { code, msg in
                if code == DeveloperPortalResultCodes.appIDDoesNotExist {
                    return DeveloperPortalError.appIDDoesNotExist(identifier: appID.identifier)
                }
                if code == DeveloperPortalResultCodes.appGroupDoesNotExist {
                    return DeveloperPortalError.appGroupDoesNotExist(msg)
                }
                return nil
            }
        )
        return resp.appId ?? appID
    }

    func listProvisioningProfiles(includeTeamProfiles: Bool = true, for team: Team, session: Session) async throws -> [ListedProvisioningProfile] {
        var params: [String: any Sendable] = [:]
        if includeTeamProfiles { params["includeTeamProfiles"] = true }
        let resp: ListedProfileResponse = try await sendRequest(
            url: Constants.URLs.listProvisioningProfiles,
            additionalParameters: params,
            session: session,
            team: team
        )
        return resp.provisioningProfiles ?? []
    }

    func downloadProvisioningProfile(
        for appID: AppID,
        isTeamProfile: Bool = true,
        subPlatform: String? = nil,
        deviceType: DeviceType = .iPhone,
        team: Team,
        session: Session
    ) async throws -> ProvisioningProfile {
        if !isTeamProfile {
            let profiles = try await listProvisioningProfiles(includeTeamProfiles: false, for: team, session: session)
            guard let matched = profiles.first(where: { $0.bundleIdentifier == appID.bundleIdentifier || $0.appId?.appIdId == appID.identifier }),
                  let profileID = matched.identifier else {
                throw DeveloperPortalError.invalidProvisioningProfileIdentifier(appID.bundleIdentifier)
            }
            let resp: ProfileResponse = try await sendRequest(
                url: Constants.URLs.downloadManualProvisioningProfile,
                additionalParameters: ["provisioningProfileId": profileID],
                session: session,
                team: team
            )
            guard let profile = try resp.provisioningProfile?.toProvisioningProfile() else {
                throw ServerError.badServerResponse(reason: "Missing provisioning profile", jsonPayload: "")
            }
            return profile
        }

        var params = ["appIdId": appID.identifier]
        if let subPlatform { params["subPlatform"] = subPlatform }
        else if deviceType.contains(.appleTV) { params["subPlatform"] = "tvOS" }
        else if deviceType.contains(.mac) { params["subPlatform"] = "macOS" }
        else if deviceType.contains(.visionPro) { params["subPlatform"] = "visionOS" }

        let resp: ProfileResponse = try await sendRequest(
            url: Constants.URLs.downloadProvisioningProfile,
            additionalParameters: params,
            session: session,
            team: team,
            resultCodeHandler: { code, _ in
                (code == DeveloperPortalResultCodes.appIDDoesNotExist || code == DeveloperPortalResultCodes.appIDDoesNotExistAlternate)
                    ? DeveloperPortalError.appIDDoesNotExist(identifier: appID.identifier) : nil
            }
        )
        guard let profile = try resp.provisioningProfile?.toProvisioningProfile() else {
            throw ServerError.badServerResponse(reason: "Missing provisioning profile", jsonPayload: "")
        }
        return profile
    }
}
