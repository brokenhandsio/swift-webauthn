//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2022 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if Configuration
public import Configuration

extension WebAuthnManager.Configuration {
    /// Creates a new WebAuthnManager/Configuration using values from the provided reader.
    ///
    /// ## Configuration keys
    /// - `relyingPartyID` (string, required): The relying party id, based on the host's domain (e.g. _login.example.com_).
    /// - `relyingPartyName` (string, required): Name for the Relying Party. Can be any string.
    /// - `relyingPartyOrigin` (string, required): The domain, with HTTP protocol (e.g. _https://login.example.com_).
    ///
    /// - Parameter config: The config reader to read configuration values from.
    /// - Throws: When a required key is missing or is not a string.
    @available(macOS 15.0, iOS 18.0, watchOS 11.0, tvOS 18.0, visionOS 2.0, *)
    public init(config: ConfigReader) throws {
        self.init(
            relyingPartyID: try config.requiredString(forKey: "relyingPartyID"),
            relyingPartyName: try config.requiredString(forKey: "relyingPartyName"),
            relyingPartyOrigin: try config.requiredString(forKey: "relyingPartyOrigin")
        )
    }
}
#endif
