import Foundation

public extension DeveloperPortal {
    func updateAppID(_ appID: AppID, team: Team, session: Session) async throws -> AppID {
        var parameters: [String: any Sendable] = ["appIdId": appID.identifier]
        for (feature, value) in appID.features {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased() == "true" { parameters[feature.rawValue] = true }
            else if trimmed.lowercased() == "false" { parameters[feature.rawValue] = false }
            else { parameters[feature.rawValue] = trimmed }
        }
        let response: AppIDResponse = try await sendRequest(
            url: Constants.URLs.updateAppID,
            additionalParameters: parameters,
            session: session,
            team: team
        )
        guard let updated = response.appId else {
            throw ServerError.badServerResponse(reason: "Missing appId in update response", jsonPayload: "")
        }
        return updated
    }

    func updateAppGroup(_ appGroup: AppGroup, team: Team, session: Session) async throws -> AppGroup {
        let parameters = [
            "applicationGroup": appGroup.identifier,
            "name": appGroup.name,
            "identifier": appGroup.groupID
        ]
        let response: AppGroupResponse = try await sendRequest(
            url: Constants.URLs.updateApplicationGroup,
            additionalParameters: parameters,
            session: session,
            team: team
        )
        return response.applicationGroup ?? appGroup
    }

    func deleteAppGroup(_ appGroup: AppGroup, team: Team, session: Session) async throws -> Bool {
        let _: EmptyResponse = try await sendRequest(
            url: Constants.URLs.deleteApplicationGroup,
            additionalParameters: ["applicationGroup": appGroup.identifier],
            session: session,
            team: team
        )
        return true
    }

    func createProvisioningProfile(
        name: String,
        appID: AppID,
        certificateIDs: [String],
        deviceIDs: [String],
        subPlatform: String? = nil,
        distributionType: String = "limited",
        team: Team,
        session: Session
    ) async throws -> ProvisioningProfile {
        var parameters: [String: any Sendable] = [
            "provisioningProfileName": name,
            "appIdId": appID.identifier,
            "distributionType": distributionType,
            "certificateIds": certificateIDs
        ]
        if (!deviceIDs.isEmpty && distributionType != "store" && distributionType != "developer-id") || distributionType == "limited" {
            parameters["deviceIds"] = deviceIDs
        }
        if let subPlatform { parameters["subPlatform"] = subPlatform }
        let response: ProfileResponse = try await sendRequest(
            url: Constants.URLs.createProvisioningProfile,
            additionalParameters: parameters,
            session: session,
            team: team
        )
        guard let profile = try response.provisioningProfile?.toProvisioningProfile() else {
            throw ServerError.badServerResponse(reason: "Missing provisioning profile in create response", jsonPayload: "")
        }
        return profile
    }

    func updateProvisioningProfile(
        profileID: String,
        name: String,
        appIDId: String,
        certificateIDs: [String],
        deviceIDs: [String],
        subPlatform: String? = nil,
        distributionType: String = "limited",
        team: Team,
        session: Session
    ) async throws -> ProvisioningProfile {
        var parameters: [String: any Sendable] = [
            "provisioningProfileId": profileID,
            "provisioningProfileName": name,
            "appIdId": appIDId,
            "distributionType": distributionType,
            "certificateIds": certificateIDs
        ]
        if (!deviceIDs.isEmpty && distributionType != "store" && distributionType != "developer-id") || distributionType == "limited" {
            parameters["deviceIds"] = deviceIDs
        }
        if let subPlatform { parameters["subPlatform"] = subPlatform }
        let response: ProfileResponse = try await sendRequest(
            url: Constants.URLs.regenProvisioningProfile,
            additionalParameters: parameters,
            session: session,
            team: team
        )
        guard let profile = try response.provisioningProfile?.toProvisioningProfile() else {
            throw ServerError.badServerResponse(reason: "Missing provisioning profile in regen response", jsonPayload: "")
        }
        return profile
    }

    func downloadProvisioningProfile(profileID: String, team: Team, session: Session) async throws -> ProvisioningProfile {
        let response: ProfileResponse = try await sendRequest(
            url: Constants.URLs.downloadManualProvisioningProfile,
            additionalParameters: ["provisioningProfileId": profileID],
            session: session,
            team: team
        )
        guard let profile = try response.provisioningProfile?.toProvisioningProfile() else {
            throw ServerError.badServerResponse(reason: "Missing provisioning profile in download response", jsonPayload: "")
        }
        return profile
    }

    func createProvisioningProfile(
        name: String,
        appID: AppID,
        certificateIDs: [String],
        deviceIDs: [String],
        type: ProfileType,
        team: Team,
        session: Session
    ) async throws -> ProvisioningProfile {
        try await createProvisioningProfile(
            name: name,
            appID: appID,
            certificateIDs: certificateIDs,
            deviceIDs: deviceIDs,
            subPlatform: type.subPlatformParameter,
            distributionType: type.distributionTypeParameter,
            team: team,
            session: session
        )
    }

    func updateProvisioningProfile(
        profileID: String,
        name: String,
        appIDId: String,
        certificateIDs: [String],
        deviceIDs: [String],
        type: ProfileType,
        team: Team,
        session: Session
    ) async throws -> ProvisioningProfile {
        try await updateProvisioningProfile(
            profileID: profileID,
            name: name,
            appIDId: appIDId,
            certificateIDs: certificateIDs,
            deviceIDs: deviceIDs,
            subPlatform: type.subPlatformParameter,
            distributionType: type.distributionTypeParameter,
            team: team,
            session: session
        )
    }

    func downloadProvisioningProfile(for appID: AppID, isTeamProfile: Bool = true, type: ProfileType, team: Team, session: Session) async throws -> ProvisioningProfile {
        try await downloadProvisioningProfile(
            for: appID,
            isTeamProfile: isTeamProfile,
            subPlatform: type.subPlatformParameter,
            deviceType: type.primaryDeviceType,
            team: team,
            session: session
        )
    }

    func deleteProvisioningProfile(profileID: String, team: Team, session: Session) async throws -> Bool {
        let _: EmptyResponse = try await sendRequest(
            url: Constants.URLs.deleteProvisioningProfile,
            additionalParameters: ["provisioningProfileId": profileID],
            session: session,
            team: team
        )
        return true
    }

    func disableDevice(_ device: Device, team: Team, session: Session) async throws -> Device {
        var parameters = ["deviceNumber": device.identifier, "status": "d"]
        if let deviceID = device.deviceID { parameters["deviceId"] = deviceID }
        if !device.name.isEmpty { parameters["name"] = device.name }
        let _: EmptyResponse = try await sendRequest(
            url: Constants.URLs.disableDevice,
            additionalParameters: parameters,
            session: session,
            team: team
        )
        var updated = device
        updated.status = "d"
        return updated
    }

    func removeAuthDevice(id: String, session: Session) async throws -> Bool {
        guard let deleteURL = URL(string: "\(Constants.URLs.appleAuthDevices.absoluteString)/\(id)") else {
            throw DeveloperPortalError.invalidParameters(cause: "Invalid device ID URL for '\(id)'")
        }
        var request = URLRequest(url: deleteURL)
        request.httpMethod = "DELETE"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(customHeaders.appleAuth.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(session.authToken, forHTTPHeaderField: "X-Apple-Session-Token")
        request.setValue("X-Apple-GS-Token \(session.authToken)", forHTTPHeaderField: "Authorization")
        request.setValue(session.anisetteData.oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD")
        request.setValue(session.anisetteData.machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
        request.setValue(String(session.anisetteData.routingInfo), forHTTPHeaderField: "X-Apple-I-MD-RINFO")
        request.setValue(session.anisetteData.localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
        let (_, response) = try await self.session.performRequest(request)
        if let httpResp = response as? HTTPURLResponse, httpResp.isSuccess {
            return true
        }
        return false
    }
}
