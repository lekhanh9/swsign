import Foundation

public struct Account: Sendable, Codable, Equatable, Hashable, Identifiable {
    public var id: String { identifier }
    public var identifier: String
    public var appleID: String
    public var firstName: String
    public var lastName: String

    public var name: String {
        [firstName, lastName].filter { !$0.isEmpty }.joined(separator: " ")
    }

    public init(appleID: String, identifier: String, firstName: String = "", lastName: String = "") {
        self.appleID = appleID
        self.identifier = identifier
        self.firstName = firstName
        self.lastName = lastName
    }
}
