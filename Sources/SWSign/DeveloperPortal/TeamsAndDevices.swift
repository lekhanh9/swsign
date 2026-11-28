import Foundation

public extension DeveloperPortal {
    func fetchTeams(for account: Account, session: Session) async throws -> [Team] {
        let response: ListTeamsResponse = try await sendRequest(url: Constants.URLs.listTeams, session: session)
        let teams = (response.teams ?? []).map { team in
            var copy = team
            copy.account = account
            return copy
        }
        if teams.isEmpty { throw DeveloperPortalError.noTeams }
        return teams
    }

    func fetchDevices(for team: Team, types: DeviceType = .all, session: Session) async throws -> [Device] {
        let response: ListDevicesResponse = try await sendRequest(url: Constants.URLs.listDevices, session: session, team: team)
        return (response.devices ?? []).filter { types.contains($0.type) }
    }

    func registerDevice(
        name: String,
        identifier: String,
        type: DeviceType,
        team: Team,
        session: Session
    ) async throws -> Device {
        var params = ["deviceNumber": identifier, "name": name]
        if type.contains(.appleTV) {
            params["DTDK_Platform"] = "tvos"
            params["subPlatform"] = "tvOS"
        } else {
            params["DTDK_Platform"] = "ios"
        }
        let response: DeviceResponse = try await sendRequest(
            url: Constants.URLs.addDevice,
            additionalParameters: params,
            session: session,
            team: team,
            resultCodeHandler: { code, msg in
                code == DeveloperPortalResultCodes.deviceAlreadyRegistered ? DeveloperPortalError.deviceAlreadyRegistered(cause: msg) : nil
            }
        )
        guard let device = response.device else {
            throw ServerError.badServerResponse(reason: "Missing registered device", jsonPayload: "")
        }
        return device
    }

    func updateDevice(_ device: Device, team: Team, session: Session) async throws -> Device {
        var params = ["name": device.name, "deviceNumber": device.identifier]
        if let id = device.deviceID { params["deviceId"] = id }
        if let status = device.status { params["status"] = status }
        let response: DeviceResponse = try await sendRequest(url: Constants.URLs.updateDevice, additionalParameters: params, session: session, team: team)
        return response.device ?? device
    }

    func deleteDevice(_ device: Device, team: Team, session: Session) async throws -> Bool {
        var params = ["deviceNumber": device.identifier]
        if let id = device.deviceID { params["deviceId"] = id }
        let _: EmptyResponse = try await sendRequest(url: Constants.URLs.deleteDevice, additionalParameters: params, session: session, team: team)
        return true
    }

    func fetchAuthDevices(session: Session) async throws -> [AuthDevice] {
        var req = URLRequest(url: Constants.URLs.appleAuthDevices)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue(customHeaders.appleAuth.userAgent, forHTTPHeaderField: "User-Agent")
        req.setValue(session.authToken, forHTTPHeaderField: "X-Apple-Session-Token")
        req.setValue("X-Apple-GS-Token \(session.authToken)", forHTTPHeaderField: "Authorization")
        req.setValue(session.anisetteData.oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD")
        req.setValue(session.anisetteData.machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
        req.setValue(session.anisetteData.routingInfo, forHTTPHeaderField: "X-Apple-I-MD-RINFO")
        req.setValue(session.anisetteData.localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")

        let (data, resp) = try await self.session.performRequest(req)
        guard let http = resp as? HTTPURLResponse, http.isSuccess,
              let list = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return list.compactMap { dict in
            guard let id = (dict["id"] as? String) ?? (dict["deviceId"] as? String) else { return nil }
            return AuthDevice(
                id: id,
                name: (dict["name"] as? String) ?? "Device",
                model: dict["model"] as? String,
                modelDisplayName: dict["modelDisplayName"] as? String,
                osVersion: dict["osVersion"] as? String,
                serialNumber: dict["serialNumber"] as? String,
                isCurrentDevice: (dict["currentDevice"] as? Bool) ?? false
            )
        }
    }
}
